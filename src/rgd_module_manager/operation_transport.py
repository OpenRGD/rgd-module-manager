"""Private, separately provisioned EXT-01C.6 mTLS transport. No read-profile upgrade."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
import socket
import ssl
import sys

from proposal import digest
from service_contract import MAX_FRAME
from .console_transport import LOOPBACK, _frame, _read, _tls_session
from .operation_contract import OPERATOR, PROFILE, SERVICE, decode, require, validate_response
from .operations import Operations, custody, private, read_private
from .transport import Budget, TransportError

SERVER = "manager.install.openrgd.invalid"
NAMES = {role: role + ".install.openrgd.invalid" for role in (OPERATOR, SERVICE)}
TIMEOUT = 12


def _credentials(path, *, server):
    directory = private(path)
    for name in ("ca.pem", "cert.pem", "key.pem"):
        read_private(directory / name)
    peers = NAMES if server else {"manager": SERVER}
    pins = {}
    for peer in peers:
        raw = read_private(directory / (peer + ".pem"))
        pins[peer] = digest(ssl.PEM_cert_to_DER_cert(raw.decode("ascii")))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER if server else ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.verify_mode = ssl.CERT_REQUIRED
    ctx.set_alpn_protocols([PROFILE])
    if server:
        ctx.num_tickets = 0
    else:
        ctx.hostname_checks_common_name = False
    ctx.load_verify_locations(cafile=str(directory / "ca.pem"))
    ctx.load_cert_chain(directory / "cert.pem", directory / "key.pem", password=b"")
    return ctx, pins


@contextmanager
def _channel(conn, credentials, end, *, server):
    context, pins = credentials
    budget = Budget.at(end)
    with _tls_session(conn, context, budget, None if server else SERVER) as tls:
        cert = digest(tls.getpeercert(binary_form=True))
        names = NAMES if server else {"manager": SERVER}
        matched = [role for role, pin in pins.items() if cert == pin and
                   tls.getpeercert().get("subjectAltName") == (("DNS", names[role]),)]
        require(len(matched) == 1 and tls.selected_alpn_protocol() == PROFILE, "DENIED")
        budget.check()
        yield tls, matched[0]


def call(identity, port, raw):
    """One explicit request. Treat lost ACK as unknown and query by the original job ID."""
    decode("Request", raw)
    credentials = _credentials(identity, server=False)
    end = Budget.start(TIMEOUT)
    attempted = False
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as conn:
            end.prepare(conn)
            conn.connect((LOOPBACK, port))
            end.check()
            with _channel(conn, credentials, end, server=False) as (tls, _):
                data = _frame(raw)
                attempted = True
                end.sendall(tls, data)
                reply = _read(tls, end)
                validate_response(raw, reply)
        end.check()
        return reply
    except (OSError, ValueError) as exc:
        # This is local uncertainty, never a peer rejection or a replay signal.
        if attempted:
            raise TransportError("OUTCOME_UNKNOWN") from exc
        raise


class Listener:
    def __init__(self, sock, credentials, owner):
        self.socket, self.credentials, self.owner = sock, credentials, owner
        self.port = sock.getsockname()[1]

    def serve_one(self):
        conn, _ = self.socket.accept()
        with conn:
            try:
                end = Budget.start(TIMEOUT)
                with _channel(conn, self.credentials, end, server=True) as (tls, role):
                    raw = _read(tls, end)
                    reply = self.owner.handle(role, raw)
                    end.sendall(tls, _frame(reply))
                return True
            except (OSError, ValueError):
                return False


@contextmanager
def serve(prefix, config, port):
    credentials = _credentials(config, server=True)
    with custody(prefix) as root:
        owner = Operations(root, config, credentials[1])
        try:
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
                sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                sock.bind((LOOPBACK, port))
                sock.listen(8)
                yield Listener(sock, credentials, owner)
        finally:
            owner.close()


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--identity", required=True)
    parser.add_argument("--port", type=int, required=True)
    commands = parser.add_subparsers(dest="action", required=True)
    commands.add_parser("serve", allow_abbrev=False).add_argument("--prefix", required=True)
    commands.add_parser("call", allow_abbrev=False)
    args = parser.parse_args(argv)
    try:
        require(0 < args.port <= 65535, "DENIED")
        if args.action == "serve":
            with serve(args.prefix, args.identity, args.port) as listener:
                print(listener.owner.instance, flush=True)
                while True:
                    listener.serve_one()
        reply = call(args.identity, args.port, sys.stdin.buffer.read(MAX_FRAME + 1))
        sys.stdout.buffer.write(reply)
        return 0 if decode("Response", reply)["status"] == "OK" else 2
    except KeyboardInterrupt:
        return 130
    except (OSError, ValueError, ImportError):
        print("INSTALL_CHANNEL_UNAVAILABLE", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
