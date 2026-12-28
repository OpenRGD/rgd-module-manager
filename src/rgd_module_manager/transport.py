"""Linux same-UID AF_UNIX framing for the read-only service ABI.

Trusted private directory and local OS peer identity; no TCP, HTTP, TLS,
network proxy, credential forwarding or claim of individual user identity.
"""
from __future__ import annotations
from pathlib import Path
import math
import os
import socket
import stat
import struct
import sys
import time

from service_contract import ABIError,MAX_FRAME,decode,validate_response

class TransportError(ValueError):pass

def need(ok,code):
    if not ok:raise TransportError(code)

def endpoint(path,uid):
    need(sys.platform=="linux" and hasattr(socket,"SO_PEERCRED"),"LINUX_PEERCRED_REQUIRED")
    need(type(uid) is int and uid>=0,"PEER_UID_REQUIRED")
    p=Path(path).expanduser()
    need(p.is_absolute() and ".." not in p.parts and 0<len(os.fsencode(p))<=103,"SOCKET_PATH_INVALID")
    try:
        for parent in p.parents:
            need(stat.S_ISDIR(parent.lstat().st_mode),"SOCKET_PARENT_UNSAFE")
        s=p.parent.lstat()
        need(s.st_uid==uid and not s.st_mode&0o077,"PRIVATE_SOCKET_DIRECTORY_REQUIRED")
    except OSError as e:raise TransportError("SOCKET_DIRECTORY_UNAVAILABLE") from e
    return p

def peer_uid(conn):
    raw=conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,struct.calcsize("3i"))
    _,uid,_=struct.unpack("3i",raw)
    return uid

def _tick(value):
    # No coercion of strings, booleans or user numeric subclasses.
    try:
        if type(value) in (float, int) and value >= 0 and math.isfinite(value):
            return value
    except OverflowError:
        pass
    raise TransportError("CLOCK_INVALID")


class Budget:
    """One local monotonic observation chain per connection side, never renewed."""

    def __init__(self, end):
        self.end = _tick(end)
        self.last = None

    @classmethod
    def start(cls, seconds):
        need(type(seconds) in (int, float) and 0 < seconds <= 30, "SOCKET_TIMEOUT_INVALID")
        now = _tick(time.monotonic())
        budget = cls(now + seconds)
        need(budget.end > now, "SOCKET_TIMEOUT_INVALID")
        budget.last = now
        return budget

    @classmethod
    def at(cls, end):
        # The standalone framing helpers also take absolute numeric deadlines.
        return end if isinstance(end, cls) else cls(end)

    def check(self):
        now = _tick(time.monotonic())
        need(self.last is None or now >= self.last, "CLOCK_INVALID")
        self.last = now
        left = self.end - now
        need(left > 0, "SOCKET_DEADLINE")
        return left

    def prepare(self, conn):
        try:
            conn.settimeout(self.check())
        except OverflowError as exc:
            raise TransportError("SOCKET_TIMEOUT_INVALID") from exc
        self.check()

    def recv(self, conn, size):
        self.prepare(conn)
        part = conn.recv(size)
        self.check()
        need(type(part) is bytes and len(part) <= size, "IO_CONTRACT")
        return part

    def sendall(self, conn, data):
        self.prepare(conn)
        # Opaque progress on failure. Never retry even after a late success.
        result = conn.sendall(data)
        self.check()
        need(result is None, "IO_CONTRACT")


def deadline(seconds):
    return Budget.start(seconds).end


def remaining(conn, end):
    Budget.at(end).prepare(conn)


def exact(conn, size, end):
    need(type(size) is int and 0 < size <= MAX_FRAME, "INVALID_INPUT")
    budget = Budget.at(end)
    data = bytearray()
    while len(data) < size:
        part = budget.recv(conn, size - len(data))
        need(part, "FRAME_TRUNCATED")
        data.extend(part)
    raw = bytes(data)
    budget.check()
    return raw


def read_frame(conn, end):
    budget = Budget.at(end)
    n, = struct.unpack("!I", exact(conn, 4, budget))
    need(0 < n <= MAX_FRAME, "FRAME_LIMIT")
    return exact(conn, n, budget)


def frame(raw):
    need(type(raw) is bytes and 0 < len(raw) <= MAX_FRAME, "FRAME_LIMIT")
    return struct.pack("!I", len(raw)) + raw


def receive(conn, end):
    budget = Budget.at(end)
    raw = read_frame(conn, budget)
    # Only the Unix profile requires EOF here. Never release on a late EOF.
    need(budget.recv(conn, 1) == b"", "FRAME_TRAILING_BYTES")
    return raw


def send(conn, raw, end):
    budget = Budget.at(end)
    budget.sendall(conn, frame(raw))
    budget.prepare(conn)
    result = conn.shutdown(socket.SHUT_WR)
    budget.check()
    need(result is None, "IO_CONTRACT")


def call(path, raw, *, expected_uid=None, timeout=5):
    """One request; no automatic fallback, retry or server-selected path."""
    decode("Request", raw)
    uid = os.geteuid() if expected_uid is None else expected_uid
    p = endpoint(path, uid)
    budget = Budget.start(timeout)
    try:
        s = p.lstat()
        need(stat.S_ISSOCK(s.st_mode) and s.st_uid == uid and not s.st_mode & 0o077,
             "SOCKET_IDENTITY_INVALID")
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as conn:
            budget.prepare(conn)
            conn.connect(str(p))
            budget.check()
            need(peer_uid(conn) == uid, "SERVER_PEER_REJECTED")
            send(conn, raw, budget)
            reply = receive(conn, budget)
            validate_response(raw, reply)
        budget.check()
        return reply
    except (OSError, ABIError) as e:
        raise TransportError("SERVICE_CALL_FAILED") from e

class UnixServer:
    """One bounded connection at a time. No background workers or autostart."""
    def __init__(self,path,service,*,io_timeout=3):
        self.uid=os.geteuid()
        need(self.uid!=0,"UNPRIVILEGED_SERVICE_REQUIRED")
        self.path=endpoint(path,self.uid);self.service=service
        deadline(io_timeout);self.io_timeout=io_timeout
        self.sock=None;self._inode=None
    def __enter__(self):
        need(self.sock is None and not os.path.lexists(self.path),"SOCKET_ALREADY_EXISTS")
        sock=socket.socket(socket.AF_UNIX,socket.SOCK_STREAM)
        try:
            sock.bind(str(self.path))
            s=self.path.lstat();self._inode=(s.st_dev,s.st_ino)
            os.chmod(self.path,0o600);sock.listen(8)
            self.sock=sock
            return self
        except (OSError,ValueError):
            sock.close();self._cleanup()
            raise
    def _cleanup(self):
        if self._inode is not None:
            try:
                s=self.path.lstat()
                if stat.S_ISSOCK(s.st_mode) and (s.st_dev,s.st_ino)==self._inode:self.path.unlink()
            except FileNotFoundError:pass
            self._inode=None
    def __exit__(self,*args):
        if self.sock is not None:self.sock.close();self.sock=None
        self._cleanup()
    def serve_one(self):
        need(self.sock is not None,"SERVICE_NOT_OPEN")
        conn,_=self.sock.accept()
        with conn:
            try:
                budget = Budget.start(self.io_timeout)
                need(peer_uid(conn)==self.uid,"CLIENT_PEER_REJECTED")
                raw = receive(conn, budget)
                # Invalid envelope never reaches the backend.
                decode("Request",raw)
                budget.check()
                reply = self.service.handle(raw)
                send(conn, reply, budget)
                return True
            except (OSError,ABIError,TransportError):
                # No unbound error or backend data for an invalid connection.
                return False
    def serve_forever(self):
        while True:self.serve_one()
