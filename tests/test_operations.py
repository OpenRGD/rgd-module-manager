"""Actual mutually authenticated peers and real SQLite. No public or hardware endpoint."""
from contextlib import contextmanager
from pathlib import Path
import socket
import sqlite3
import tempfile
import threading
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

from jsonschema import Draft202012Validator
from proposal import digest, encode_proposal, parse
from rgd_module_manager import installation as inst
from rgd_module_manager import operation_contract as abi
from rgd_module_manager import operation_transport as wire
from rgd_module_manager.console_transport import _frame, READS
from rgd_module_manager.jobs import JobError
from operation_lab import Peer, draft, provision, reference, write, TARGET

ZERO = "sha256:" + "0" * 64


class Tests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.config = self.directory / "manager"
        self.journal = provision(self.directory)
        self.root = self.journal.root
        self.jid = uuid4().hex
        self.key = {"job_id": self.jid}

    @contextmanager
    def session(self):
        with wire.serve(self.root, self.config, 0) as listener:
            self.server = listener
            self.owner = listener.owner
            self.console = Peer(self.directory, listener.port, self.owner.instance)
            self.operator = Peer(self.directory, listener.port, self.owner.instance, "operator")
            closing = threading.Event()
            listener.socket.settimeout(0.06)

            def listen():
                while not closing.is_set():
                    try:
                        listener.serve_one()
                    except socket.timeout:
                        continue

            thread = threading.Thread(target=listen, daemon=True)
            thread.start()
            try:
                yield
            finally:
                closing.set()
                thread.join(6)
                self.assertFalse(thread.is_alive())

    def denied(self, peer, method, params, code):
        result = peer.send(method, params)
        self.assertEqual((result["status"], result["error"], result["result"]), ("ERROR", code, None))
        self.assertNotIn(str(self.directory), str(result))

    def plan(self, mode="source_only"):
        decision = self.console.prepare(draft(mode), self.jid)
        self.assertEqual(decision["state"], "PENDING")
        self.ref = reference(decision)
        self.bound = dict(self.key, plan_sha256=self.ref["plan_sha256"])
        self.consent = dict(self.ref, confirm_build_scripts=mode == "build")
        return decision

    def approved(self, mode="source_only"):
        self.plan(mode)
        self.assertEqual(self.operator.invoke("install.approve", self.consent)["state"], "APPROVED")

    def queued(self):
        self.approved()
        return self.console.invoke("jobs.submit", self.ref)

    def test_published_closed_schema_and_core_read_boundary(self):
        Draft202012Validator.check_schema(abi.SCHEMA)
        published = Path(__file__).resolve().parents[1] / "contracts/manager-install/v0.1.0/manager-install.schema.json"
        self.assertEqual(published.read_bytes(), abi.schema_bytes())
        self.assertEqual(READS, {"manager.describe", "discovery.list", "jobs.list", "lifecycle.status"})
        bad = [("install.prepare", dict(self.key, request_utf8="{}", source_kind="CATALOG_PREVIEW", source_sha256=ZERO)),
               ("jobs.run", dict(self.key, prefix="/tmp", policy={})), ("install.apply", {}),
               ("lifecycle.start", {}), ("install.approve", dict(self.key, operator="self"))]
        for method, params in bad:
            with self.assertRaises(ValueError):
                abi.request(uuid4().hex, TARGET, method, params)
        raw = abi.request(uuid4().hex, TARGET, "jobs.get", self.key)
        for malformed in (raw.replace(b"false", b"true"), b'{"method":"jobs.get",' + raw[1:],
                          b"[]" * 33000, raw.replace(b"0.1.0", b"0.2.0")):
            with self.assertRaises(ValueError):
                abi.decode("Request", malformed)

    def test_capabilities_derive_from_both_direct_identities(self):
        with self.session():
            service = self.console.invoke("operations.describe", {})
            operator = self.operator.invoke("operations.describe", {})
            self.assertEqual(service["scope_sha256"], operator["scope_sha256"])
            self.assertEqual(service["role"], "console")
            self.assertEqual(operator["role"], "operator")
            self.assertNotIn("install.approve", service["methods"])
            self.assertNotIn("jobs.run", operator["methods"])
            self.assertFalse(service["auto_retry"] or service["auto_start"])
            self.assertEqual(self.console.send("operations.describe", {}, target="other")["error"], "DENIED")
            other = Peer(self.directory, self.server.port, self.owner.instance, "other")
            with self.assertRaises((ValueError, OSError)):
                other.invoke("operations.describe", {})
            self.assertEqual(self.journal.list(), [])

    def test_untrusted_files_and_dual_controllers_rejected(self):
        with self.session():
            with self.assertRaisesRegex(abi.Rejected, "BUSY"), wire.serve(self.root, self.config, 0):
                self.fail("duplicate custody")
        (self.config / "key.pem").chmod(0o644)
        with self.assertRaises(abi.Rejected), wire.serve(self.root, self.config, 0):
            self.fail("unsafe key")

    def test_exact_plan_approval_and_independent_build_consent(self):
        with self.session():
            result = self.plan("build")
            self.assertEqual(self.operator.invoke("install.review", self.key), result)
            plan = result["review"]["plan"]
            self.assertEqual(plan["request_sha256"], digest(draft("build")))
            self.assertTrue(plan["build_scripts_may_execute"])
            self.denied(self.console, "install.approve", self.consent, "DENIED")
            self.denied(self.operator, "install.approve", dict(self.consent, confirm_build_scripts=False), "BUILD_CONSENT")
            self.denied(self.console, "jobs.submit", self.ref, "APPROVAL_REQUIRED")
            self.denied(self.operator, "install.approve", dict(self.consent, plan_sha256=ZERO), "PLAN_CHANGED")
            self.denied(self.operator, "install.approve", dict(self.consent, review_sha256=ZERO), "PLAN_CHANGED")
            self.operator.invoke("install.approve", self.consent)
            self.denied(self.operator, "install.approve", self.consent, "CONFLICT")
            self.denied(self.operator, "jobs.submit", self.ref, "DENIED")
            self.denied(self.console, "jobs.run", self.ref, "NOT_FOUND")
            self.assertEqual(self.journal.list(), [])
            self.assertFalse((self.root / "modules").exists())

    def test_wrong_release_foreign_inputs_and_source_change_rejected(self):
        with self.session():
            source = self.console.invoke("operations.describe", {})["source_sha256"]
            p = dict(self.key, source_kind="LEGACY_LOCAL", request_utf8=draft().decode(), source_sha256=source)
            self.denied(self.console, "install.prepare", dict(p, source_sha256=ZERO), "SOURCE_CHANGED")
            for raw in (draft().replace(b"0.2.0", b"0.2.1"), draft().replace(b"calibration", b"visual-feedback"),
                        draft().replace(b"false", b"true"), b'{"lock":{}}',
                        encode_proposal(dict(parse(draft()), prefix="/tmp", policy={})), b"null"):
                result = self.console.send("install.prepare", dict(p, request_utf8=raw.decode()))
                self.assertEqual(result["status"], "ERROR")
            self.assertFalse(self.owner.reviews)
            self.plan()
            self.denied(self.console, "install.prepare", dict(p, request_utf8=draft("build").decode()), "CONFLICT")

    def test_reduced_owner_scope_is_enforced_even_for_authenticated_clients(self):
        path = self.config / "grant.json"
        write(path, dict(parse(path.read_bytes()), allow_cancel=False, allow_reconcile=False, modes=["source_only"]))
        with self.session():
            with self.assertRaisesRegex(RuntimeError, "DENIED"):
                self.console.prepare(draft("build"))
            self.queued()
            self.denied(self.operator, "jobs.cancel", self.bound, "DENIED")
            self.denied(self.operator, "jobs.reconcile", self.bound, "DENIED")
            self.assertEqual(self.journal.get(self.jid)["state"], "QUEUED")

    def test_approval_expires_before_submit_or_run(self):
        with self.session():
            self.approved()
            with patch("time.time", return_value=time.time() + 301):
                self.denied(self.console, "jobs.submit", self.ref, "APPROVAL_EXPIRED")
            self.queued()
            self.owner.reviews[self.jid].deadline = time.monotonic() - 1
            self.denied(self.console, "jobs.run", self.ref, "APPROVAL_EXPIRED")
            self.assertEqual(self.journal.get(self.jid)["state"], "QUEUED")

    def test_revocation_blocks_effect_and_cancel_is_queued_only(self):
        with self.session():
            queued = self.queued()
            self.denied(self.console, "install.revoke", self.ref, "DENIED")
            self.operator.invoke("install.revoke", self.ref)
            self.denied(self.console, "jobs.run", self.ref, "REVOKED")
            self.assertEqual(self.console.invoke("jobs.submit", self.ref), queued)
            self.denied(self.console, "jobs.cancel", self.bound, "DENIED")
            self.assertEqual(self.operator.invoke("jobs.cancel", self.bound)["state"], "CANCELLED")
            self.denied(self.operator, "jobs.cancel", self.bound, "NOT_QUEUED")
            self.denied(self.console, "jobs.receipt", self.bound, "NO_RECEIPT")
            self.assertFalse((self.root / "modules").exists())

    def test_scope_and_policy_revalidated_before_effect(self):
        with self.session():
            self.queued()
            path = self.config / "policy.json"
            before = path.read_bytes()
            path.write_bytes(before + b" ")
            self.denied(self.console, "jobs.run", self.ref, "SCOPE_CHANGED")
            path.write_bytes(before)
            path = self.config / "grant.json"
            write(path, dict(parse(path.read_bytes()), revoked=True))
            self.denied(self.console, "jobs.run", self.ref, "SCOPE_CHANGED")
            self.assertEqual(self.journal.get(self.jid)["state"], "QUEUED")

    def test_concurrent_writers_and_changed_plan(self):
        with self.session():
            self.approved()
            with self.journal._coordinator():
                self.denied(self.console, "jobs.submit", self.ref, "BUSY")
            self.console.invoke("jobs.submit", self.ref)
            with inst.writer_lock(self.root):
                self.denied(self.console, "jobs.run", self.ref, "BUSY")
            with patch.object(inst.native, "_host", return_value="changed-profile"):
                self.denied(self.console, "jobs.run", self.ref, "PLAN_CHANGED")
            self.assertEqual(self.journal.get(self.jid)["state"], "QUEUED")

    def test_run_proof_and_transition_rollback_together(self):
        with self.session():
            self.queued()
            with patch.object(self.owner.journal, "_record_proof", side_effect=JobError("INJECTED")), \
                    patch.object(self.owner.engine, "apply") as apply:
                self.denied(self.console, "jobs.run", self.ref, "UNAVAILABLE")
                apply.assert_not_called()
            job, _, submit, run = self.journal.operation(self.jid)
            self.assertEqual(job["state"], "QUEUED")
            self.assertIsNotNone(submit)
            self.assertIsNone(run)

    def test_revoked_pre_submission_review_cannot_authorize_new_intent(self):
        with self.session():
            self.approved()
            old = self.ref
            self.operator.invoke("install.revoke", old)
            self.denied(self.console, "jobs.submit", old, "REVOKED")
            self.plan()
            self.assertNotEqual(old["review_sha256"], self.ref["review_sha256"])
            self.denied(self.console, "jobs.submit", old, "PLAN_CHANGED")
            self.denied(self.console, "jobs.submit", self.ref, "APPROVAL_REQUIRED")
            self.assertFalse(self.journal.list())

    def test_lost_submit_ack_exact_idempotency_and_proof_atomicity(self):
        with self.session():
            self.approved()
            original = self.owner.journal._record_proof
            with patch.object(self.owner.journal, "_record_proof", side_effect=JobError("INJECTED")):
                self.denied(self.console, "jobs.submit", self.ref, "UNAVAILABLE")
            self.assertEqual(self.journal.list(), [])
            # Send a valid request over real mTLS, deliberately discard the reply.
            ctx, _ = wire._credentials(self.directory / "console", server=False)
            raw = abi.request(self.owner.instance, TARGET, "jobs.submit", self.ref)
            with socket.create_connection(self.server.socket.getsockname(), 3) as sock:
                with ctx.wrap_socket(sock, server_hostname=wire.SERVER) as tls:
                    tls.sendall(_frame(raw))
                    self.assertTrue(tls.recv(1))
            self.assertEqual(self.console.invoke("jobs.get", self.key)["state"], "QUEUED")
            with patch.object(self.owner.journal, "_record_proof", wraps=original) as record:
                self.assertEqual(self.console.invoke("jobs.submit", self.ref)["event_sequence"], 1)
                record.assert_not_called()
            self.denied(self.console, "jobs.submit", dict(self.ref, review_sha256=ZERO), "CONFLICT")
            self.assertEqual(len(self.journal.list()), 1)
            _, _, proof, run = self.journal.operation(self.jid)
            self.assertEqual(parse(proof)["review_sha256"], self.ref["review_sha256"])
            self.assertIsNone(run)
            with sqlite3.connect(self.journal.path) as db, self.assertRaises(sqlite3.IntegrityError):
                db.execute("DELETE FROM operation_approvals")

    def test_restart_requires_new_operator_approval_for_queued_job(self):
        with self.session():
            self.queued()
            previous = self.owner.instance
            stale = self.ref
        with self.session():
            old = Peer(self.directory, self.server.port, previous)
            self.denied(old, "jobs.run", stale, "INSTANCE_CHANGED")
            self.denied(self.console, "jobs.run", stale, "NOT_FOUND")
            self.assertEqual(self.console.invoke("jobs.get", self.key)["state"], "QUEUED")
            self.approved()
            self.assertEqual(self.ref["plan_sha256"], stale["plan_sha256"])
            self.denied(self.console, "jobs.run", stale, "PLAN_CHANGED")
            with patch.object(self.owner.engine, "apply", side_effect=inst.InstallError("LAB")) as apply:
                self.console.invoke("jobs.run", self.ref)
                self.owner.close()
                self.assertEqual(apply.call_count, 1)
            self.assertEqual(self.console.invoke("jobs.get", self.key)["state"], "FAILED")
            self.denied(self.console, "jobs.run", self.ref, "CONFLICT")
            _, _, submit, run = self.journal.operation(self.jid)
            self.assertNotEqual(parse(submit)["review_sha256"], parse(run)["review_sha256"])

    def test_ambiguous_stage_preserved_and_no_automatic_recovery(self):
        with self.session():
            self.queued()
            with patch.object(self.owner.engine, "apply", side_effect=OSError("interruption")):
                self.console.invoke("jobs.run", self.ref)
                self.owner.close()
        stage = self.root / "modules" / abi.CAL / (inst.STAGE_PREFIX + "orphan")
        stage.mkdir(parents=True, mode=0o700)
        with self.session():
            self.assertEqual(self.console.invoke("jobs.get", self.key)["state"], "RUNNING")
            self.denied(self.console, "jobs.reconcile", self.bound, "DENIED")
            job = self.operator.invoke("jobs.reconcile", self.bound)
            self.assertEqual(job["state"], "RECOVERY_REQUIRED")
            self.assertTrue(stage.is_dir())
            stage.rmdir()  # Explicit test-owner inspection and removal of the empty fixture only.
            self.assertEqual(self.operator.invoke("jobs.reconcile", self.bound)["state"], "INTERRUPTED")
            self.denied(self.operator, "jobs.reconcile", self.bound, "CONFLICT")

    def test_foreign_principal_cannot_adopt_existing_job(self):
        with self.session():
            self.queued()
        path = self.config / "grant.json"
        changed = parse(path.read_bytes())
        changed["operator"]["subject"] = "unrelated"
        write(path, changed)
        with self.session():
            self.denied(self.console, "jobs.get", self.key, "DENIED")
            self.denied(self.operator, "jobs.cancel", self.bound, "DENIED")

    def test_response_substitution_and_operator_scope_binding(self):
        with self.session():
            decision = self.plan()
            raw = abi.request(self.owner.instance, TARGET, "install.review", self.key)
            valid = abi.response(raw, result=decision)
            for changed in (valid.replace(self.jid.encode(), uuid4().hex.encode()),
                            valid.replace(self.owner.instance.encode(), uuid4().hex.encode()),
                            valid.replace(b"source_only", b"build"),
                            valid.replace(b"false", b"true")):
                with self.assertRaises(ValueError):
                    abi.validate_response(raw, changed)


if __name__ == "__main__":
    unittest.main(verbosity=2)
