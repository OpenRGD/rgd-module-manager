"""Linux same-UID AF_UNIX framing for the read-only service ABI.

Trusted private directory and local OS peer identity; no TCP, HTTP, TLS,
network proxy, credential forwarding or claim of individual user identity.
"""
from __future__ import annotations
from pathlib import Path
import os
import socket
import stat
import struct
import sys
import time
from contextlib import contextmanager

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

def deadline(seconds):
    need(type(seconds) in (int,float) and 0<seconds<=30,"SOCKET_TIMEOUT_INVALID")
    return time.monotonic()+seconds

def remaining(conn,end):
    left=end-time.monotonic()
    need(left>0,"SOCKET_DEADLINE")
    conn.settimeout(left)

def exact(conn,size,end):
    data=bytearray()
    while len(data)<size:
        remaining(conn,end)
        part=conn.recv(size-len(data))
        need(bool(part),"FRAME_TRUNCATED")
        data.extend(part)
    return bytes(data)

def receive(conn,end):
    n=struct.unpack("!I",exact(conn,4,end))[0]
    need(0<n<=MAX_FRAME,"FRAME_LIMIT")
    raw=exact(conn,n,end)
    # Half-close proves there is no extra request or second frame.
    remaining(conn,end)
    need(conn.recv(1)==b"","FRAME_TRAILING_BYTES")
    return raw

def send(conn,raw,end):
    need(type(raw) is bytes and 0<len(raw)<=MAX_FRAME,"FRAME_LIMIT")
    remaining(conn,end)
    conn.sendall(struct.pack("!I",len(raw))+raw)
    conn.shutdown(socket.SHUT_WR)

def call(path,raw,*,expected_uid=None,timeout=5):
    """One request; no automatic fallback, retry or server-selected path."""
    decode("Request",raw)
    uid=os.geteuid() if expected_uid is None else expected_uid
    p=endpoint(path,uid);end=deadline(timeout)
    try:
        s=p.lstat()
        need(stat.S_ISSOCK(s.st_mode) and s.st_uid==uid and not s.st_mode&0o077,"SOCKET_IDENTITY_INVALID")
        with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
            remaining(conn,end);conn.connect(str(p))
            need(peer_uid(conn)==uid,"SERVER_PEER_REJECTED")
            send(conn,raw,end)
            reply=receive(conn,end)
            validate_response(raw,reply)
            return reply
    except (OSError,ABIError) as e:raise TransportError("SERVICE_CALL_FAILED") from e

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
                need(peer_uid(conn)==self.uid,"CLIENT_PEER_REJECTED")
                raw=receive(conn,deadline(self.io_timeout))
                # Invalid envelope never reaches the backend.
                decode("Request",raw)
                reply=self.service.handle(raw)
                send(conn,reply,deadline(self.io_timeout))
                return True
            except (OSError,ABIError,TransportError):
                # No unbound error or backend data for an invalid connection.
                return False
    def serve_forever(self):
        while True:self.serve_one()
