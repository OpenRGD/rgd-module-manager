"""Synthetic external inputs, real TLS, owner and SQLite. No release fetch here."""
from dataclasses import replace
from pathlib import Path
import sqlite3
import threading
import time
import unittest
from unittest.mock import patch

import principals
from fixture import Fixture
from operation_lab import draft, reference
from proposal import digest, encode_proposal, parse
from rgd_module_manager import installation as inst
from rgd_module_manager.jobs import JobJournal
from rgd_module_manager.operation_contract import COMMIT, REF, Rejected, schema_bytes
from rgd_module_manager.operation_transport import serve


def approve(f, jid=None):
    ref = reference(f.console.prepare(draft(), jid))
    f.operator.invoke("install.approve", dict(**ref, confirm_build_scripts=False))
    return ref


class Profile(unittest.TestCase):
    def test_metadata_is_non_authorizing_and_abi_stays_closed(self):
        root = Path(__file__).resolve().parents[2] / "contracts"
        row = parse((root / "principal-admission/v0.1.0/STATUS.json").read_bytes())
        self.assertEqual(row["profile"], principals.PROFILE)
        self.assertEqual(row["status"], "SOURCE_LAB_ONLY")
        self.assertEqual(row["operational_disposition"], principals.OPERATIONAL_DISPOSITION)
        self.assertEqual(row["operational_disposition"], "HOLD")
        for field in ("identity_verified", "appointment_verified", "holder_verified",
                      "current_authority_verified", "grants_authority", "actuation_enabled"):
            self.assertIs(row[field], False)
        self.assertEqual(row["source_pins"]["calibration"], COMMIT)
        self.assertEqual(row["reference"], list(REF))
        self.assertEqual("sha256:" + row["schema_sha256"], digest(schema_bytes()))


class Admission(unittest.TestCase):
    def setUp(self):
        self.f = Fixture()
        self.addCleanup(self.f.temp.cleanup)

    def test_exact_profiles_no_discovery_alias_or_transfer(self):
        f = self.f
        original = f.operator_pin
        with f.session():
            current = f.current
            check = f.guard.access
            for field, value in (("subject", None), ("subject", "Operator-one"),
                                 ("issuer", "https://issuer"), ("actor_kind", "workload"),
                                 ("client_id", "console-client"), ("required_scope", "configuration.read"),
                                 ("audience", "periph")):
                new = replace(original.expected, **{field: value})
                f.guard.operator = replace(original, expected=new)
                with self.subTest(field=field), self.assertRaises(Rejected):
                    check(f.owner)
            for field in ("claim_sha256", "target_id", "target_sha256", "binding_issuer_ref",
                          "certificate_sha256", "session", "profile_ref"):
                f.guard.operator = replace(original, **{field: "different"})
                with self.subTest(pin=field), self.assertRaises(Rejected):
                    check(f.owner)
            f.guard.operator = original
            for bad in (current.console_claim, current.operator_claim + b" ", b"{}"):
                f.current = replace(current, operator_claim=bad)
                with self.assertRaises(Rejected):
                    check(f.owner)
            claim = parse(current.operator_claim)
            claim["grants_authority"] = True
            raw = encode_proposal(claim)
            f.guard.operator = replace(original, claim_sha256=digest(raw))
            f.current = replace(current, operator_claim=raw)
            with self.assertRaises(Rejected):
                check(f.owner)

    def test_current_introspection_rechecked_both_roles(self):
        f = self.f
        base = f.current
        with f.session():
            ref = reference(f.console.prepare(draft()))
            for which in ("console_row", "operator_row"):
                for key, value in (
                    ("active", False), ("iss", "foreign"), ("sub", "operator-ONE"),
                    ("aud", ["manager-lab", "other"]), ("scope", "config.read"),
                    ("sid", "other-session"), ("cnf", base.console_row["cnf"] if which == "operator_row"
                     else base.operator_row["cnf"]), ("act", {}), ("may_act", {}),
                    ("exp", int(time.time())), ("iat", True), ("client_id", "not-enrolled"),
                ):
                    row = dict(getattr(base, which), **{key: value})
                    f.current = replace(base, **{which: row})
                    with self.subTest(which=which, key=key):
                        reply = f.operator.send("install.approve", dict(**ref, confirm_build_scripts=False))
                        self.assertEqual(reply["error"], "DENIED")
                        self.assertIsNone(reply["result"])
                        self.assertEqual(f.owner.reviews[ref["job_id"]].state, "PENDING")
            row = base.operator_row.copy()
            del row["sid"]
            f.current = replace(base, operator_row=row)
            self.assertEqual(f.console.send("operations.describe", {})["error"], "DENIED")

    def test_window_purpose_grant_policy_and_action_independent(self):
        f = self.f
        with f.session():
            for field in ("grant_sha256", "policy_sha256", "purpose", "action", "expires_at"):
                f.current = replace(f.current, window=replace(f.window, **{field: "new"}))
                with self.subTest(field=field):
                    self.assertEqual(f.console.send("operations.describe", {})["error"], "DENIED")
            f.current = replace(f.current, window=f.window, status="INDETERMINATE")
            self.assertEqual(f.operator.send("operations.describe", {})["error"], "UNAVAILABLE")
            f.guard.read_current = lambda: None
            self.assertEqual(f.console.send("operations.describe", {})["error"], "UNAVAILABLE")
        f.window = replace(f.window, purpose="catalog")
        with self.assertRaises(Rejected):
            f.profile()

    def test_identity_loss_or_conflict_latched_until_independent_reprovision(self):
        f = self.f
        with f.session():
            initial = f.current
            for status in ("LOST", "WITHDRAWN", "CLONE_CONFLICT", "RETIRED"):
                guard = f.profile()
                f.current = replace(initial, status=status)
                with self.assertRaises(Rejected):
                    guard.access(f.owner)
                f.current = initial
                with self.assertRaises(Rejected):
                    guard.access(f.owner)

    def test_deadline_shortened_never_extended(self):
        f = self.f
        initial = f.current
        end = int(time.time()) + 40
        f.current = replace(initial, console_row=dict(initial.console_row, exp=end))
        with f.session():
            decision = f.console.prepare(draft())
            self.assertEqual(decision["review"]["expires_at"], end)
            ref = reference(decision)
            f.current = initial
            self.assertEqual(f.console.prepare(draft(), ref["job_id"]), decision)
            with patch.object(f.guard, "_time", return_value=(end, end)):
                self.assertEqual(f.operator.send("install.approve", dict(
                    **ref, confirm_build_scripts=False))["error"], "APPROVAL_EXPIRED")
            f.guard._started = (time.time() - 3, time.monotonic())
            self.assertEqual(f.console.send("operations.describe", {})["error"], "UNAVAILABLE")

    def test_change_during_approval(self):
        f = self.f
        with f.session():
            ref = reference(f.console.prepare(draft()))
            original = f.owner._plan

            def change(*args):
                result = original(*args)
                f.current = replace(f.current, status="CLONE_CONFLICT")
                return result

            with patch.object(f.owner, "_plan", side_effect=change):
                self.assertEqual(f.operator.send("install.approve", dict(
                    **ref, confirm_build_scripts=False))["error"], "DENIED")
            self.assertEqual(f.owner.reviews[ref["job_id"]].state, "PENDING")

    def test_private_context_is_bound_before_approval_and_submission(self):
        f = self.f
        with f.session():
            ref = approve(f)
            item = f.owner.reviews[ref["job_id"]]
            self.assertEqual(item.value["expires_at"], f.window.expires_at)
            self.assertNotIn("binding", item.result())
            item.binding = digest(b"other-session")
            self.assertEqual(f.console.send("jobs.submit", ref)["error"], "DENIED")
            self.assertEqual(f.journal.list(), [])

    def test_withdrawal_after_proof_before_submit_commit(self):
        self._withdraw_before_commit("submit")

    def test_withdrawal_after_proof_before_running_commit(self):
        self._withdraw_before_commit("run")

    def _withdraw_before_commit(self, phase):
        f = self.f
        record = JobJournal._record_proof
        with f.session():
            ref = approve(f)
            if phase == "run":
                f.console.invoke("jobs.submit", ref)

            def withdraw(db, jid, which, proof):
                record(db, jid, which, proof)
                if which == phase:
                    f.guard.withdraw()

            with patch.object(JobJournal, "_record_proof", side_effect=withdraw), \
                    patch.object(f.owner.engine, "apply") as apply:
                self.assertEqual(f.console.send("jobs." + phase, ref)["error"], "DENIED")
                f.owner.close()
                apply.assert_not_called()
            self.assertEqual([j["state"] for j in f.journal.list()], ["QUEUED"] if phase == "run" else [])
            if phase == "run":
                self.assertIsNone(f.journal.operation(ref["job_id"])[3])

    def test_final_source_reread_and_audit_failure_roll_back_both(self):
        f = self.f
        base = f.current
        record = principals._record
        with f.session():
            ref = approve(f)
            for fault, expected in (("storage", "OUTCOME_UNKNOWN"), ("unavailable", "UNAVAILABLE")):
                def fail(*args):
                    record(*args)
                    if fault == "storage":
                        raise sqlite3.OperationalError("storage unavailable")
                    f.current = replace(base, status="UNKNOWN")

                with patch.object(principals, "_record", side_effect=fail):
                    self.assertEqual(f.console.send("jobs.submit", ref)["error"], expected)
                self.assertEqual(f.journal.list(), [])
                with f.journal._db() as db:
                    self.assertFalse(db.execute("SELECT 1 FROM sqlite_master WHERE name IN "
                                                "('operation_bindings','operation_approvals')").fetchone())
                f.current = base

    def test_concurrent_withdrawal_serializes_after_local_commit(self):
        f = self.f
        record = principals._record
        entered, returned = threading.Event(), threading.Event()
        with f.session():
            ref = approve(f)

            def withdraw():
                entered.set()
                f.guard.withdraw()
                returned.set()

            thread = threading.Thread(target=withdraw, daemon=True)

            def contend(*args):
                record(*args)
                thread.start()
                self.assertTrue(entered.wait(2))
                self.assertFalse(returned.is_set())

            with patch.object(principals, "_record", side_effect=contend):
                self.assertEqual(f.console.invoke("jobs.submit", ref)["state"], "QUEUED")
            thread.join(2)
            self.assertTrue(returned.is_set())
            self.assertEqual(f.console.send("jobs.run", ref)["error"], "DENIED")
            self.assertEqual(f.journal.get(ref["job_id"])["state"], "QUEUED")

    def test_post_running_withdrawal_does_not_undo_or_suppress_result(self):
        f = self.f
        with f.session():
            ref = approve(f)
            submitted = f.console.invoke("jobs.submit", ref)
            self.assertEqual(f.console.invoke("jobs.submit", ref), submitted)

            def effect(**kwargs):
                f.guard.withdraw()
                raise inst.InstallError("LAB")

            with patch.object(f.owner.engine, "apply", side_effect=effect) as apply:
                f.console.invoke("jobs.run", ref)
                f.owner.close()
                apply.assert_called_once()
            self.assertEqual(f.journal.get(ref["job_id"])["state"], "FAILED")
            self.assertEqual(f.console.send("jobs.run", ref)["error"], "DENIED")
            with f.journal._db() as db:
                records = db.execute("SELECT phase,context FROM operation_bindings ORDER BY phase").fetchall()
                self.assertEqual([row[0] for row in records], ["run", "submit"])
                self.assertEqual(records[0][1], records[1][1])
                with self.assertRaises(sqlite3.IntegrityError):
                    db.execute("UPDATE operation_bindings SET context='new'")
            disk = f.journal.path.read_bytes()
            for value in (b"fixture-session", b"operator-one", b"fixture:appointment", b"Bearer", b"PRIVATE KEY"):
                self.assertNotIn(value, disk)

    def test_queued_restart_fresh_approval_same_job_no_resubmit(self):
        f = self.f
        with f.session():
            ref = approve(f)
            jid = ref["job_id"]
            first = f.console.invoke("jobs.submit", ref)
        with f.session():
            self.assertEqual(f.console.invoke("jobs.get", {"job_id": jid}), first)
            self.assertEqual(f.operator.send("install.review", {"job_id": jid})["error"], "NOT_FOUND")
            self.assertEqual(f.console.send("jobs.run", ref)["error"], "NOT_FOUND")
            fresh = approve(f, jid)
            self.assertNotEqual(fresh["review_sha256"], ref["review_sha256"])
            self.assertEqual(f.console.send("jobs.submit", fresh)["error"], "CONFLICT")
            with patch.object(f.owner.engine, "apply", side_effect=inst.InstallError("LAB")) as apply:
                f.console.invoke("jobs.run", fresh)
                f.owner.close()
                apply.assert_called_once()
        with f.session():
            self.assertEqual(f.console.invoke("jobs.get", {"job_id": jid})["state"], "FAILED")
            self.assertEqual(len(f.journal.list()), 1)
            _, _, submission, execution = f.journal.operation(jid)
            self.assertEqual(parse(submission)["review_sha256"], ref["review_sha256"])
            self.assertEqual(parse(execution)["review_sha256"], fresh["review_sha256"])

    def test_no_downgrade_or_remap_after_restart(self):
        f = self.f
        with f.session():
            ref = approve(f)
            f.console.invoke("jobs.submit", ref)
        with self.assertRaises(Rejected), serve(f.journal.root, f.config, 0):
            self.fail("downgrade")
        f.operator_pin = replace(f.operator_pin, session="replacement")
        f.current = replace(f.current, operator_row=dict(f.current.operator_row, sid="replacement"))
        with self.assertRaises(Rejected), f.session():
            self.fail("history transfer")

    def test_no_window_extension_or_missing_binding_protection_on_reopen(self):
        f = self.f
        with f.session():
            ref = approve(f)
            f.console.invoke("jobs.submit", ref)
        original = f.window
        f.window = replace(original, expires_at=original.expires_at + 1)
        f.current = replace(f.current, window=f.window)
        with self.assertRaises(Rejected), f.session():
            self.fail("renewal inherited history")
        f.window = original
        f.current = replace(f.current, window=original)
        with f.journal._db(True) as db:
            db.execute("DROP TRIGGER binding_no_UPDATE")
        with self.assertRaises(Rejected), f.session():
            self.fail("missing protection")

    def test_unbound_history_cannot_be_adopted(self):
        f = self.f
        with patch.object(f, "profile", return_value=None), f.session():
            ref = approve(f)
            f.console.invoke("jobs.submit", ref)
        with self.assertRaises(Rejected), f.session():
            self.fail("adopted unbound history")

    def test_revoke_and_cancel_are_separate(self):
        f = self.f
        with f.session():
            ref = approve(f)
            bound = {k: ref[k] for k in ("job_id", "plan_sha256")}
            f.console.invoke("jobs.submit", ref)
            f.operator.invoke("install.revoke", ref)
            self.assertEqual(f.console.send("jobs.run", ref)["error"], "REVOKED")
            self.assertEqual(f.journal.get(ref["job_id"])["state"], "QUEUED")
            self.assertEqual(f.console.send("jobs.cancel", bound)["error"], "DENIED")
            self.assertEqual(f.operator.invoke("jobs.cancel", bound)["state"], "CANCELLED")


if __name__ == "__main__":
    unittest.main()
