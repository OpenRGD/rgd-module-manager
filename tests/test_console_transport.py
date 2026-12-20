"""Real mutual TLS, isolated prefixes and the pinned Manager ABI."""
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from pathlib import Path
import socket
import ssl
import struct
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from proposal import digest, encode_proposal
from service_contract import ABIError, validate_response
from planning_fixture import A, B, C, E, CAT, LID, fixture_catalog, fixture_policy, fixture_host, fixture_request
from rgd_module_manager import console_transport as bridge
from rgd_module_manager.installation import InstallError, writer_lock
from rgd_module_manager.jobs import JobError, JobJournal
from rgd_module_manager.planning import open_planning_session
from rgd_module_manager.transport import TransportError
from test_service import Base
from test_trusted_review import CatalogFixture
from test_catalog_preview import preview_metadata
from tools.review_trusted_candidate import MemoryMetadata, BASE
from console_identities import identities


class TransportTests(Base):
    def setUp(self):
        super().setUp()
        keys = tempfile.TemporaryDirectory()
        self.addCleanup(keys.cleanup)
        self.keys = Path(keys.name)
        identities(self.keys)
        self.manager = self.keys / "manager"
        self.console = self.keys / "console"
        self.raw = self.q("manager.describe", {})

    @contextmanager
    def exchange(self, server, accepted=True):
        server.socket.settimeout(5)
        with ThreadPoolExecutor(max_workers=1) as pool:
            result = pool.submit(server.serve_one)
            yield
            self.assertIs(result.result(timeout=6), accepted)

    def call(self, server, method, params):
        raw = self.q(method, params)
        with self.exchange(server):
            reply = bridge.Relay(self.console, server.port, server.instance).handle(raw)
        self.assertNotIn(str(self.root).encode(), reply)
        return validate_response(raw, reply)

    def test_scoped_reads_and_quiescent_journal(self):
        job = self.submit()
        before = self.journal.path.read_bytes()
        with bridge.owner(self.root, self.manager, 0) as server:
            self.assertEqual(server.socket.getsockname()[0], "127.0.0.1")
            description = self.call(server, "manager.describe", {})
            self.assertFalse(description["result"]["mutation_supported"])
            inventory = self.call(server, "discovery.list", {"source_kind": "LEGACY_LOCAL"})
            self.assertFalse(inventory["result"]["installable"])
            life = self.call(server, "lifecycle.status", self.key)
            self.assertEqual(life["result"]["execution"], "unknown")
            jobs = self.call(server, "jobs.list", {"limit": 1, "after_job_id": None})
            self.assertEqual(jobs["result"]["jobs"], [job])
            for reply in (inventory, life, jobs):
                self.assertEqual(reply["service_instance_id"], server.instance)
                self.assertFalse(reply["grants_authority"])
            for name in ("policy_raw", "request_raw", "plan_raw", "receipt_raw"):
                self.assertNotIn(name, str(jobs))
            rejected = self.call(server, "discovery.list", {"source_kind": "CATALOG_PREVIEW"})
            self.assertEqual(rejected["error"]["code"], "SOURCE_UNAVAILABLE")
        self.assertEqual(before, self.journal.path.read_bytes())

    def test_authenticated_preview_is_separate_and_read_only(self):
        graph = {A: [B, C], B: [E], C: [E], E: []}
        data = encode_proposal(fixture_catalog(graph))
        signer = CatalogFixture()
        cache = self.keys / "cache"
        cache.mkdir()
        session = open_planning_session(catalog_raw=data, catalog_id=CAT, ledger_id=LID, cache_dir=cache,
            metadata_base_url=BASE, fetcher=MemoryMetadata(preview_metadata(signer, data, 1)),
            bootstrap=signer.bootstrap, prior_raw=None)
        with bridge.owner(self.root, self.manager, 0, preview_session=session,
                          host_raw=encode_proposal(fixture_host()),
                          policy_raw=encode_proposal(fixture_policy(sorted(graph)))) as server:
            report = self.call(server, "discovery.list", {"source_kind": "CATALOG_PREVIEW"})
            self.assertEqual(report["result"]["source_sha256"], digest(data))
            self.assertFalse(report["result"]["installable"])

    def test_same_root_different_leaf_rejected_both_ways(self):
        for manager, client in ((self.manager, "other-console"), (self.keys / "other-manager", "console")):
            with self.subTest(client=client), bridge.owner(self.root, manager, 0) as server:
                relay = bridge.Relay(self.keys / client, server.port, server.instance)
                with patch.object(server.service, "handle") as backend, self.exchange(server, False):
                    with self.assertRaises((TransportError, OSError)):
                        relay.preflight()
                    backend.assert_not_called()

    def test_wrong_role_rejected_even_with_matching_pin(self):
        wrong = self.keys / "wrong-role"
        (self.manager / "peer.pem").write_bytes((wrong / "cert.pem").read_bytes())
        with bridge.owner(self.root, self.manager, 0) as server, self.exchange(server, False):
            with self.assertRaises((TransportError, OSError)):
                bridge.Relay(wrong, server.port, server.instance).preflight()

    def test_no_client_identity_wrong_protocol_and_plaintext(self):
        with bridge.owner(self.root, self.manager, 0) as server:
            for case in ("no-client", "wrong-alpn", "plaintext", "tls12"):
                with self.subTest(case=case), self.exchange(server, False):
                    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
                    ctx.load_verify_locations(cafile=str(self.console / "ca.pem"))
                    if case != "no-client":
                        ctx.load_cert_chain(self.console / "cert.pem", self.console / "key.pem")
                    if case == "tls12":
                        ctx.maximum_version = ssl.TLSVersion.TLSv1_2
                    ctx.set_alpn_protocols(["other" if case == "wrong-alpn" else bridge.ALPN])
                    with socket.create_connection(server.socket.getsockname(), 3) as sock:
                        try:
                            if case == "plaintext":
                                sock.sendall(self.raw)
                                self.assertFalse(sock.recv(1))
                            else:
                                with ctx.wrap_socket(sock, server_hostname=bridge.MANAGER) as tls:
                                    tls.sendall(server.instance.encode() + bridge._frame(self.raw))
                                    self.assertFalse(tls.recv(1))
                        except (ssl.SSLError, ConnectionError):
                            pass
            self.assertEqual(self.call(server, "manager.describe", {})["status"], "OK")

    def test_both_ends_limit_methods_and_owner_rejects_bad_frames(self):
        denied = [self.q("jobs.get", {"job_id": uuid4().hex}),
                  self.q("discovery.status", {**self.key, "source_kind": "LEGACY_LOCAL"}),
                  self.q("planning.preview", {"catalog_sha256": "sha256:" + "a"*64,
                                              "request": fixture_request([A])}),
                  self.raw.replace(b"manager.describe", b"jobs.submit"),
                  self.raw.replace(b"manager.describe", b"lifecycle.start")]
        with bridge.owner(self.root, self.manager, 0) as server:
            relay = bridge.Relay(self.console, server.port, server.instance)
            for raw in denied:
                with self.assertRaises((TransportError, ABIError)):
                    relay.handle(raw)
            bad = [bridge._frame(raw) for raw in denied] + [
                bytes(4), struct.pack("!I", bridge.MAX_FRAME + 1), bridge._frame(self.raw)*2]
            with patch.object(server.service, "handle") as backend:
                for wire in bad:
                    with self.exchange(server, False), socket.create_connection(server.socket.getsockname(), 3) as sock:
                        with relay.identity[0].wrap_socket(sock, server_hostname=bridge.MANAGER) as tls:
                            tls.sendall(server.instance.encode() + wire)
                            try:
                                self.assertFalse(tls.recv(1))
                            except ConnectionError:
                                pass
                backend.assert_not_called()

    def test_reject_stale_instance_before_dispatch_and_rebind_explicitly(self):
        with bridge.owner(self.root, self.manager, 0) as first:
            relay = bridge.Relay(self.console, first.port, first.instance)
            with self.exchange(first):
                relay.preflight()
        with self.assertRaises(OSError):
            relay.preflight()
        with bridge.owner(self.root, self.manager, first.port) as second:
            self.assertNotEqual(first.instance, second.instance)
            with patch.object(second.service, "handle") as backend, self.exchange(second, False):
                with self.assertRaises((TransportError, OSError)):
                    relay.preflight()
                backend.assert_not_called()
            with self.exchange(second):
                bridge.Relay(self.console, second.port, second.instance).preflight()

    def test_response_bound_to_request_and_instance(self):
        with bridge.owner(self.root, self.manager, 0) as server:
            original = server.service.handle(self.raw)
            for bad in (original.replace(server.instance.encode(), uuid4().hex.encode()),
                        server.service.handle(self.q("manager.describe", {}))):
                with patch.object(server.service, "handle", return_value=bad), self.exchange(server, False):
                    with self.assertRaises((TransportError, OSError)):
                        bridge.Relay(self.console, server.port, server.instance).handle(self.raw)
                with self.assertRaises((TransportError, ABIError)):
                    bridge._bound(self.raw, bad, server.instance)

    def test_no_concurrent_writer_and_explicit_release(self):
        with bridge.owner(self.root, self.manager, 0):
            with self.assertRaisesRegex(JobError, "JOB_BUSY"), bridge.owner(self.root, self.manager, 0):
                self.fail("competing owner")
            with self.assertRaisesRegex(InstallError, "INSTALL_BUSY"), writer_lock(self.root):
                self.fail("competing installer")
        with self.journal._coordinator(), writer_lock(self.root):
            with self.assertRaisesRegex(JobError, "JOB_JOURNAL_READ_ONLY"):
                with JobJournal(self.engine, read_only=True)._db(True):
                    self.fail("writable connection")

    def test_replaced_journal_stops_reads(self):
        with bridge.owner(self.root, self.manager, 0) as server:
            journal = self.journal.path
            journal.rename(self.root / "previous")
            JobJournal.initialize(self.engine)
            with self.exchange(server, False), self.assertRaises((OSError, TransportError)):
                bridge.Relay(self.console, server.port, server.instance).preflight()

    def test_no_implicit_init_recovery_or_unsafe_secrets(self):
        key = self.console / "key.pem"
        key.chmod(0o644)
        with self.assertRaisesRegex(TransportError, "IDENTITY_FILE_UNSAFE"):
            bridge.Relay(self.console, 443, uuid4().hex)
        key.chmod(0o600)
        key.rename(self.console / "original")
        key.symlink_to("original")
        with self.assertRaisesRegex(TransportError, "IDENTITY_FILE_UNSAFE"):
            bridge.Relay(self.console, 443, uuid4().hex)
        self.root.chmod(0o755)
        with self.assertRaisesRegex(TransportError, "PREFIX_NOT_PRIVATE"), bridge.owner(self.root, self.manager, 0):
            self.fail("public prefix")
        self.root.chmod(0o700)
        sidecar = Path(str(self.journal.path) + "-wal")
        sidecar.touch()
        with self.assertRaisesRegex(JobError, "JOURNAL_RECOVERY_REQUIRED"), bridge.owner(self.root, self.manager, 0):
            self.fail("pending recovery")
        sidecar.unlink()
        self.journal.path.unlink()
        with self.assertRaises(JobError), bridge.owner(self.root, self.manager, 0):
            self.fail("missing journal")
        self.assertFalse(self.journal.path.exists())


if __name__ == "__main__":
    unittest.main(verbosity=2)
