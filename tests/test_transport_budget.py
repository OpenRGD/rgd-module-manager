"""Manager-side negative conformance. Disposable peers, no installation or external provider."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
import socket
import ssl
import struct
import tempfile
import threading
import unittest
from unittest.mock import Mock, patch
from uuid import uuid4

from service_contract import MAX_FRAME, request
from rgd_module_manager import console_transport as reads, operation_transport as ops, transport as t
from rgd_module_manager.installation import InstallationEngine
from rgd_module_manager.jobs import JobJournal
from console_identities import identities
from operation_lab import Peer, draft, provision, reference


class Clock(threading.local):
    """Only transport samples change. Each side and the actual OS keep independent clocks."""
    now = 1.0

    def monotonic(self):
        return self.now


class Deadlines(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        clock_patch = patch.object(t, "time", self.clock)
        clock_patch.start()
        self.addCleanup(clock_patch.stop)

    def test_strict_lengths_and_frame_cap_before_io(self):
        stream = Mock()
        for size in (False, True, 0, -1, 1.0, "4", MAX_FRAME + 1):
            with self.subTest(size=size), self.assertRaisesRegex(t.TransportError, "INVALID_INPUT"):
                t.exact(stream, size, 2.0)
        for data in (b"", b"x" * (MAX_FRAME + 1), bytearray(b"1"), "x"):
            with self.assertRaisesRegex(t.TransportError, "FRAME_LIMIT"):
                t.send(stream, data, 2.0)
        self.assertEqual(stream.mock_calls, [])
        self.assertEqual(len(reads._frame(b"x" * MAX_FRAME)), MAX_FRAME + 4)

    def test_strict_time_samples_and_absolute_end(self):
        stream = Mock()
        for invalid in (False, True, None, "1", -1, 10**400, float("nan"), float("inf"), -float("inf")):
            self.clock.now = 1.0
            with self.assertRaises(t.TransportError):
                t.exact(stream, 1, invalid)
            self.clock.now = invalid
            with self.assertRaises(t.TransportError):
                t.exact(stream, 1, 2.0)
            with self.assertRaises(t.TransportError):
                t.deadline(1)
        self.clock.now = 1.0
        for seconds in (False, True, 0, -0.5, 31, float("inf"), float("nan")):
            with self.assertRaises(t.TransportError):
                t.deadline(seconds)
        self.assertEqual(stream.mock_calls, [])

    def test_invalid_progress_is_not_data(self):
        for part in (b"xx", "x", bytearray(b"x"), None, 1):
            stream = Mock()
            stream.recv.return_value = part
            with self.assertRaisesRegex(t.TransportError, "IO_CONTRACT"):
                t.exact(stream, 1, 2.0)
            stream.recv.assert_called_once_with(1)
        stream = Mock()
        stream.sendall.return_value = 1
        with self.assertRaisesRegex(t.TransportError, "IO_CONTRACT"):
            t.send(stream, b"x", 2.0)
        stream.shutdown.assert_not_called()

    def test_second_fragment_cannot_erase_previous_post_read_tick(self):
        stream = Mock()
        def first(n):
            self.clock.now = 1.5
            return b"x"
        def arm(left):
            if stream.recv.called:
                self.clock.now = 1.4
        stream.recv.side_effect = first
        stream.settimeout.side_effect = arm
        with self.assertRaisesRegex(t.TransportError, "CLOCK_INVALID"):
            t.exact(stream, 2, 2.0)
        stream.recv.assert_called_once_with(2)

    def test_header_body_and_termination_have_one_budget(self):
        for read in (t.receive, reads._read, ops._read):
            self.clock.now = 1.0
            stream = Mock()
            def recv(n):
                if n == 4:
                    self.clock.now = 1.5
                    return struct.pack("!I", 1)
                self.clock.now = 1.25
                return b"x"
            stream.recv.side_effect = recv
            with self.assertRaisesRegex(t.TransportError, "CLOCK_INVALID"):
                read(stream, 2.0)
            self.assertEqual(stream.recv.call_count, 2)

    def test_late_eof_or_pending_never_completes_frame(self):
        for read in (t.receive, reads._read):
            self.clock.now = 1.0
            stream = Mock()
            def finish():
                self.clock.now = 2.0
                return 0
            def recv(n):
                if n == 4:
                    return struct.pack("!I", 2)
                if n == 2:
                    return b"ok"
                finish()
                return b""
            stream.recv.side_effect = recv
            stream.pending.side_effect = finish
            with self.assertRaisesRegex(t.TransportError, "SOCKET_DEADLINE"):
                read(stream, 2.0)

    def test_eof_trailing_or_missing_and_tls_pending(self):
        for extra in (b"x", bytearray(), None, TimeoutError()):
            stream = Mock()
            stream.recv.side_effect = [struct.pack("!I", 1), b"x", extra]
            with self.assertRaises((t.TransportError, TimeoutError)):
                t.receive(stream, 2.0)
            self.assertEqual(stream.recv.call_count, 3)
        for extra in (1, False, None, -1):
            stream = Mock()
            stream.recv.side_effect = [struct.pack("!I", 1), b"x"]
            stream.pending.return_value = extra
            with self.assertRaisesRegex(t.TransportError, "FRAME_TRAILING_BYTES"):
                reads._read(stream, 2.0)

    def test_real_final_read_late_or_regressed(self):
        for after in (2.0, 2.1, 0.9, float("nan")):
            self.clock.now = 1.0
            left, right = socket.socketpair()
            with left, right:
                left.sendall(b"ok")
                stream = Mock(wraps=right)
                def receive(n):
                    data = right.recv(n)
                    self.clock.now = after
                    return data
                stream.recv.side_effect = receive
                with self.assertRaises(t.TransportError):
                    t.exact(stream, 2, 2.0)
                stream.recv.assert_called_once_with(2)

    def test_real_late_send_and_half_close_no_replay(self):
        for stage in ("sendall", "shutdown"):
            for after in (2.0, 2.1, 0.9):
                self.clock.now = 1.0
                left, right = socket.socketpair()
                with left, right:
                    right.settimeout(1)
                    stream = Mock(wraps=left)
                    def late(arg):
                        getattr(left, stage)(arg)
                        self.clock.now = after
                    getattr(stream, stage).side_effect = late
                    with self.assertRaises(t.TransportError):
                        t.send(stream, b"x", 2.0)
                    stream.sendall.assert_called_once_with(t.frame(b"x"))
                    if stage == "sendall":
                        stream.shutdown.assert_not_called()
                        left.shutdown(socket.SHUT_WR)
                    else:
                        stream.shutdown.assert_called_once_with(socket.SHUT_WR)
                    self.assertEqual(right.recv(5), t.frame(b"x"))
                    self.assertEqual(right.recv(1), b"")

    def test_opaque_progress_no_retry_or_half_close(self):
        for exc in (OSError(), InterruptedError(), TimeoutError()):
            stream = Mock()
            stream.sendall.side_effect = exc
            with self.assertRaises(type(exc)):
                t.send(stream, b"one", 2.0)
            stream.sendall.assert_called_once()
            stream.shutdown.assert_not_called()

    def test_unix_owner_cannot_renew_timeout_after_dispatch(self):
        raw = request(uuid4().hex, "manager.describe", {})
        left, right = socket.socketpair()
        with tempfile.TemporaryDirectory() as d, left, right:
            service = Mock()
            def handle(data):
                self.clock.now = 2.0
                return b"late"
            service.handle.side_effect = handle
            server = t.UnixServer(Path(d) / "read.sock", service, io_timeout=1)
            server.sock = Mock()
            server.sock.accept.return_value = (right, None)
            left.sendall(t.frame(raw))
            left.shutdown(socket.SHUT_WR)
            self.assertFalse(server.serve_one())
            service.handle.assert_called_once_with(raw)
            left.settimeout(1)
            self.assertEqual(left.recv(1), b"")


@contextmanager
def exchange(listener):
    listener.socket.settimeout(5)
    with ThreadPoolExecutor(max_workers=1) as pool:
        future = pool.submit(listener.serve_one)
        yield future


@contextmanager
def shutdown_fault(clock, server, after):
    """Complete real TLS shutdown then alter the observed clock, or drop close_notify."""
    unwrap = ssl.SSLSocket.unwrap
    def finish(tls):
        if tls.server_side != server:
            return unwrap(tls)
        if after is None:
            raise OSError("fixture: missing close_notify")
        plain = unwrap(tls)
        clock.now = after
        return plain
    with patch.object(ssl.SSLSocket, "unwrap", finish):
        yield


class TLS(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.clock = Clock()
        clock_patch = patch.object(t, "time", self.clock)
        clock_patch.start()
        self.addCleanup(clock_patch.stop)

    @contextmanager
    def read_pair(self):
        identities(self.root)
        state = self.root / "state"
        state.mkdir(mode=0o700)
        JobJournal.initialize(InstallationEngine(state))
        with reads.owner(state, self.root / "manager", 0) as listener:
            yield listener, reads.Relay(self.root / "console", listener.port, listener.instance)

    def test_real_late_server_handshake_never_dispatches(self):
        original = ssl.SSLContext.wrap_socket
        def handshake(ctx, *args, **kw):
            tls = original(ctx, *args, **kw)
            if tls.server_side:
                self.clock.now = 1.0 + reads.TIMEOUT
            return tls
        with self.read_pair() as (listener, relay), patch.object(listener.service, "handle") as backend, \
                patch.object(ssl.SSLContext, "wrap_socket", handshake), exchange(listener) as result:
            with self.assertRaises((OSError, t.TransportError)):
                relay.preflight()
            self.assertFalse(result.result(timeout=5))
            backend.assert_not_called()

    def test_real_console_shutdown_must_complete_on_time(self):
        with self.read_pair() as (listener, relay):
            for after in (1.0 + reads.TIMEOUT, 0.9):
                self.clock.now = 1.0
                with shutdown_fault(self.clock, False, after), exchange(listener) as result:
                    with self.assertRaises(t.TransportError):
                        relay.preflight()
                    self.assertTrue(result.result(timeout=5))
            self.clock.now = 1.0
            with shutdown_fault(self.clock, True, None), exchange(listener) as result:
                with self.assertRaises((OSError, t.TransportError)):
                    relay.preflight()
                self.assertFalse(result.result(timeout=5))

    def test_real_owner_shutdown_failure_does_not_assert_peer_failure(self):
        with self.read_pair() as (listener, relay), shutdown_fault(self.clock, True, 0.9), \
                exchange(listener) as result:
            relay.preflight()  # clean on the client despite a late local observation at the owner
            self.assertFalse(result.result(timeout=5))

    def test_partial_tls_send_is_unconfirmed_no_second_connection(self):
        journal = provision(self.root)
        original = ssl.SSLSocket.sendall
        attempts = []
        def partial(tls, data, *args, **kwargs):
            if tls.server_side:
                return original(tls, data, *args, **kwargs)
            attempts.append(len(data))
            original(tls, data[:2])
            raise OSError("fixture: opaque partial write")
        with ops.serve(journal.root, self.root / "manager", 0) as listener:
            peer = Peer(self.root, listener.port, listener.owner.instance)
            with patch.object(ssl.SSLSocket, "sendall", partial), \
                    patch.object(listener.owner, "handle") as dispatch, exchange(listener) as result:
                with self.assertRaisesRegex(t.TransportError, "OUTCOME_UNKNOWN"):
                    peer.send("operations.describe", {})
                self.assertFalse(result.result(timeout=5))
                dispatch.assert_not_called()
            self.assertEqual(len(attempts), 1)
            listener.socket.settimeout(0.05)
            with self.assertRaises(TimeoutError):
                listener.socket.accept()

    def test_validated_reply_still_requires_time_for_shutdown(self):
        journal = provision(self.root)
        validate = ops.validate_response
        def late(raw, reply):
            value = validate(raw, reply)
            self.clock.now = 1.0 + ops.TIMEOUT
            return value
        with ops.serve(journal.root, self.root / "manager", 0) as listener:
            peer = Peer(self.root, listener.port, listener.owner.instance)
            with patch.object(ops, "validate_response", side_effect=late) as checked, exchange(listener) as result:
                with self.assertRaisesRegex(t.TransportError, "OUTCOME_UNKNOWN"):
                    peer.send("operations.describe", {})
                checked.assert_called_once()
                self.assertFalse(result.result(timeout=5))

    def test_committed_submission_uncertain_after_shutdown_observe_only(self):
        journal = provision(self.root)
        with ops.serve(journal.root, self.root / "manager", 0) as listener:
            owner = listener.owner
            service = Peer(self.root, listener.port, owner.instance)
            human = Peer(self.root, listener.port, owner.instance, "operator")
            with exchange(listener):
                info = service.invoke("operations.describe", {})
            with exchange(listener):
                ref = reference(service.invoke("install.prepare", dict(
                    job_id=uuid4().hex, request_utf8=draft().decode(), source_kind="LEGACY_LOCAL",
                    source_sha256=info["source_sha256"])))
            with exchange(listener):
                human.invoke("install.approve", dict(**ref, confirm_build_scripts=False))
            with patch.object(owner, "handle", wraps=owner.handle) as dispatch, \
                    shutdown_fault(self.clock, False, 1.0 + ops.TIMEOUT), exchange(listener) as result:
                with self.assertRaisesRegex(t.TransportError, "OUTCOME_UNKNOWN"):
                    service.send("jobs.submit", ref)
                self.assertTrue(result.result(timeout=5))
                dispatch.assert_called_once()
            self.clock.now = 1.0
            with exchange(listener):
                observed = service.invoke("jobs.get", dict(job_id=ref["job_id"]))
            self.assertEqual(observed["state"], "QUEUED")
            self.assertEqual(journal.list(), [observed])
            self.assertIsNone(journal.operation(ref["job_id"])[3])
            self.assertFalse((journal.root / "modules").exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
