"""Opt-in Console read transport for an isolated, shared Linux loopback.

The relay terminates the existing same-UID Unix protocol. Each accepted
read uses a new, mutually authenticated TLS connection to one pinned
Manager instance. No network address, credential or method policy on wire.
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import os
from pathlib import Path
import re
import socket
import ssl
import stat
import sys
from uuid import uuid4

from service_contract import ABIError, MAX_FRAME, decode, request, validate_response
from .installation import InstallationEngine, trusted_prefix, writer_lock
from .jobs import JobJournal
from .service import ManagerService
from .transport import Budget, TransportError, UnixServer, exact, frame as _frame, need, read_frame

LOOPBACK = "127.0.0.1"
ALPN = "openrgd-console-read/1"
MANAGER = "manager.openrgd.invalid"
CONSOLE = "console.openrgd.invalid"
READS = frozenset({"manager.describe", "discovery.list", "jobs.list", "lifecycle.status"})
TIMEOUT = 3


def _identity(directory, *, server):
    # A stable, private mount per role. No system roots or environment keys.
    root = trusted_prefix(directory)
    need(stat.S_IMODE(root.lstat().st_mode) == 0o700, "IDENTITY_DIRECTORY_UNSAFE")
    for name in ("ca.pem", "cert.pem", "key.pem", "peer.pem"):
        st = (root / name).lstat()
        need(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and st.st_nlink == 1
             and stat.S_IMODE(st.st_mode) in (0o400, 0o600) and 0 < st.st_size <= MAX_FRAME,
             "IDENTITY_FILE_UNSAFE")
    peer = ssl.PEM_cert_to_DER_cert((root / "peer.pem").read_text("ascii"))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.verify_mode = ssl.CERT_REQUIRED
    context.set_alpn_protocols([ALPN])
    if server:
        context.num_tickets = 0
    else:
        context.hostname_checks_common_name = False
    context.load_verify_locations(cafile=str(root / "ca.pem"))
    context.load_cert_chain(root / "cert.pem", root / "key.pem", password=b"")
    return context, peer


@contextmanager
def _tls_session(sock, context, budget, hostname):
    """Both TLS profiles retain their own identity policy and ALPN."""
    budget.prepare(sock)
    with context.wrap_socket(sock, server_side=hostname is None, server_hostname=hostname,
                             suppress_ragged_eofs=False) as tls:
        budget.check()  # wrap_socket performs the handshake
        yield tls
        budget.prepare(tls)
        plain = tls.unwrap()
        try:
            budget.check()
        finally:
            plain.close()
    budget.check()


@contextmanager
def _channel(sock, identity, end, *, server):
    context, peer = identity
    budget = Budget.at(end)
    with _tls_session(sock, context, budget, None if server else MANAGER) as tls:
        role = CONSOLE if server else MANAGER
        need(tls.selected_alpn_protocol() == ALPN and tls.getpeercert(binary_form=True) == peer
             and tls.getpeercert().get("subjectAltName") == (("DNS", role),),
             "SERVICE_IDENTITY_REJECTED")
        budget.check()
        yield tls


def _read(tls, end):
    budget = Budget.at(end)
    raw = read_frame(tls, budget)
    pending = tls.pending()
    budget.check()
    need(type(pending) is int and pending == 0, "FRAME_TRAILING_BYTES")
    return raw


def _scope(raw):
    need(decode("Request", raw)["method"] in READS, "READ_SCOPE_DENIED")


def _bound(raw, reply, instance):
    result = validate_response(raw, reply)
    need(result["service_instance_id"] == instance, "INSTANCE_CHANGED")
    return result


class Relay:
    """Same UID as the locked Rust client. No access to Manager storage."""
    def __init__(self, identity, port, instance):
        need(re.fullmatch("[0-9a-f]{32}", instance), "INSTANCE_INVALID")
        need(0 < port <= 65535, "PORT_INVALID")
        self.identity = _identity(identity, server=False)
        self.port = port
        self.instance = instance

    def handle(self, raw):
        _scope(raw)
        end = Budget.start(TIMEOUT)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
            end.prepare(conn)
            conn.connect((LOOPBACK, self.port))
            end.check()
            with _channel(conn, self.identity, end, server=False) as tls:
                end.sendall(tls, self.instance.encode("ascii") + _frame(raw))
                reply = _read(tls, end)
                _bound(raw, reply, self.instance)
        end.check()
        return reply

    def preflight(self):
        raw = request(uuid4().hex, "manager.describe", {})
        result = validate_response(raw, self.handle(raw))
        need(result["status"] == "OK" and result["result"]["mode"] == "READ_ONLY",
             "READ_PREFLIGHT_FAILED")


def _custody(journal):
    root, db = journal.root, journal.path
    need(stat.S_IMODE(trusted_prefix(root).lstat().st_mode) == 0o700, "PREFIX_NOT_PRIVATE")
    journal.require_quiescent()
    paths = (root, db, root / ".rgd-manager-jobs.lock", root / ".rgd-manager-install.lock")
    return tuple((s.st_dev, s.st_ino, s.st_mode, s.st_uid, s.st_nlink, s.st_ctime_ns)
                 for s in (p.lstat() for p in paths))


class _Listener:
    def __init__(self, sock, identity, journal, service):
        self.socket = sock
        self.port = sock.getsockname()[1]
        self.identity = identity
        self.journal = journal
        self.state = _custody(journal)
        self.service = service
        self.instance = self.service.instance_id

    def serve_one(self):
        conn, _ = self.socket.accept()
        with conn:
            try:
                end = Budget.start(TIMEOUT)
                with _channel(conn, self.identity, end, server=True) as tls:
                    need(exact(tls, 32, end) == self.instance.encode("ascii"), "INSTANCE_CHANGED")
                    raw = _read(tls, end)
                    _scope(raw)
                    need(self.state == _custody(self.journal), "CUSTODY_CHANGED")
                    end.check()
                    reply = self.service.handle(raw)
                    _bound(raw, reply, self.instance)
                    need(self.state == _custody(self.journal), "CUSTODY_CHANGED")
                    end.sendall(tls, _frame(reply))
                return True
            except (OSError, ABIError, TransportError):
                return False


@contextmanager
def owner(prefix, identity, port, *, preview_session=None, host_raw=None, policy_raw=None):
    """Quiescent qualification only. Hold both cooperative locks in writer order."""
    credentials = _identity(identity, server=True)
    engine = InstallationEngine(prefix)
    need(stat.S_IMODE(engine.root.lstat().st_mode) == 0o700, "PREFIX_NOT_PRIVATE")
    keys = Path(identity)
    need(not keys.is_relative_to(engine.root) and not engine.root.is_relative_to(keys),
         "SEPARATE_OWNER_INPUTS_REQUIRED")
    journal = JobJournal(engine, read_only=True)
    with journal._coordinator(), writer_lock(engine.root):
        journal.list()  # Re-audit under custody before admitting a client.
        service = ManagerService(engine, journal, preview_session=preview_session,
                                 host_raw=host_raw, policy_raw=policy_raw)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.bind((LOOPBACK, port))
            sock.listen(8)
            yield _Listener(sock, credentials, journal, service)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--identity", type=Path, required=True)
    parser.add_argument("--port", type=int, required=True)
    modes = parser.add_subparsers(dest="mode", required=True)
    modes.add_parser("serve", allow_abbrev=False).add_argument("--prefix", required=True)
    client = modes.add_parser("relay", allow_abbrev=False)
    client.add_argument("--socket", required=True)
    client.add_argument("--instance", required=True)
    args = parser.parse_args(argv)
    try:
        need(0 < args.port <= 65535, "PORT_INVALID")
        if args.mode == "serve":
            with owner(args.prefix, args.identity, args.port) as server:
                print(server.instance, flush=True)
                while True:
                    server.serve_one()
        else:
            relay = Relay(args.identity, args.port, args.instance)
            relay.preflight()
            with UnixServer(args.socket, relay) as server:
                print("READY", flush=True)
                server.serve_forever()
    except KeyboardInterrupt:
        return 0
    except (OSError, ValueError, ImportError):
        print("CONSOLE_TRANSPORT_UNAVAILABLE", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
