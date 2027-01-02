"""D.4J. Signed profile in the retained release policy, without a local commands file."""
import shutil
import sys
import unittest
from unittest.mock import patch

from proposal import digest, encode_proposal as encode, parse

from cli_admission import ARGV, EXPECTED, LIMITS, REPLAY, ROOT, declaration
from cli_runtime import RuntimeCase, box, cli, fixture, inst
from rgd_module_manager.jobs import JobError
from rgd_module_manager.lifecycle import Lifecycle

SAMPLE = (ROOT / "contracts/cli-runtime/v0.1.0/example.json").read_bytes()
PIN = "sha256:728e6bcbb5f4490ba2d9baccf612afa09067b453ca75ff0e505f6ca4fef01d19"


class Publication(fixture.CliCase):
    profile_choice = SAMPLE, PIN

    def test_signed_custody_and_recheck(self):
        self.refresh(1)
        path = self.folder / "runtime/release-policy.json"
        policy = path.read_bytes()
        doc = parse(policy)
        self.assertEqual(self.receipt["approval"]["release_policy_sha256"], digest(policy))
        self.assertEqual(encode(doc["profile"]), SAMPLE)
        changed = declaration(self.sha, wall_seconds=5)
        for raw in (encode(doc["target_policy"]), policy + b" ",
                    encode(dict(doc, profile=parse(changed), profile_sha256=digest(changed)))):
            fixture.write(path, raw)
            with self.assertRaises(ValueError):
                self.acquire()
            self.assertFalse(self.dest.exists())
        fixture.write(path, policy)
        report = self.acquire()
        row, = report["releases"]
        self.assertEqual(report["schema_version"], fixture.cli.PROFILED_FORMAT)
        self.assertFalse(report["installable"] or report["runtime_evaluated"] or report["grants_authority"])
        self.assertEqual(row["runtime_profile"]["profile_sha256"], PIN)
        self.assertEqual(row["runtime_profile"]["commands"]["demo"], dict(argv=ARGV, limits=LIMITS))
        shutil.rmtree(self.source)
        self.assertEqual(fixture.acquisition.acquire(**self.kw, cli=self.selection), report)


class Consumption(RuntimeCase):
    profile_choice = SAMPLE, PIN

    def setUp(self):
        super().setUp()
        self.retained = self.dest / self.sha[7:] / "runtime/release-policy.json"
        self.original = self.retained.read_bytes()
        self.scope = dict(schema_version=cli.COMMAND_POLICY, profile_sha256=PIN, command_id="demo",
                          argv=ARGV, expected_stdout_sha256=REPLAY)

    def review(self):
        return self.life.prepare_cli(self.jid, policy=self.grant, command_id="demo")

    def test_separate_terminal_approval_and_restart(self):
        self.assertFalse(self.source.exists() or (self.root / "commands.json").exists())
        self.assertEqual(self.plan_data["schema_version"], inst.PROFILED_WHEEL_PLAN)
        receipt = self.journal.verify_installation(self.jid)
        self.assertEqual(receipt["schema_version"], cli.wheel_review.PROFILED_RECEIPT)
        self.assertEqual(receipt["local_installation_state"], "installed_inactive")
        offer = self.life.cli_commands(self.jid)
        self.assertEqual(offer["profile"]["profile_sha256"], PIN)
        self.assertEqual(offer["profile"]["commands"]["demo"], dict(argv=ARGV, limits=LIMITS))
        self.assertFalse(offer["auto_start"] or offer["grants_authority"])
        self.assertEqual(self.journal.operation(self.jid), self.install)
        self.policy_file(**self.scope)
        denied = self.process("deny", 80, command="demo")
        with self.assertRaises(JobError):
            self.life.cli_status(denied)
        rid = self.process("success", 0, command="demo")
        result = self.life.cli_status(rid)
        self.assertEqual(result["schema_version"], cli.PUBLISHED_RESULT)
        self.assertEqual(result["result"], dict(outcome="SUCCEEDED", stdout_sha256=REPLAY, stdout_bytes=865))
        for record in (self.plan_data, receipt, result):
            self.assertEqual(record["profile_sha256"], PIN)
            self.assertEqual(record["release_policy_sha256"], digest(self.original))
            self.assertEqual(record["activation"], "HOLD")
        self.policy_file(**dict(self.scope, command_id="status", argv=["status"], expected_stdout_sha256=EXPECTED))
        status = self.life.cli_status(self.process("success", 0, command="status"))
        self.assertEqual(status["result"], dict(outcome="SUCCEEDED", stdout_sha256=EXPECTED, stdout_bytes=463))
        self.assertEqual(self.journal.operation(self.jid), self.install)
        # Re-evaluate the exact persisted intent. Reject both a source downgrade
        # and a rewritten policy pin, even after the command has completed.
        with self.journal._db() as db:
            jobs, states, _ = self.journal._audit(db)
            event = dict(db.execute("SELECT * FROM lifecycle_events WHERE run_id=? AND kind='CLI_INTENT'",
                                    (rid,)).fetchone())
        intent = parse(event["policy_raw"])
        for fields in (dict(schema_version=cli.COMMAND_PLAN), dict(release_policy_sha256=digest(b"other"))):
            altered = dict(intent, plan=dict(intent["plan"], **fields))
            with self.assertRaises(JobError):
                cli.audit_event(dict(event, policy_raw=encode(altered)), jobs, states, {}, set())
        self.grant.unlink()
        shutil.rmtree(self.dest)
        shutil.rmtree(self.state.parent)
        fresh = Lifecycle(self.reopen())
        for summary in (result, status):
            self.assertEqual(fresh.cli_status(summary["run_id"]), summary)
        print("PUBLISHED_PROFILE_PASS", PIN, "demo", REPLAY, "865 bytes", "status", EXPECTED, "463 bytes", flush=True)

    def test_no_override_downgrade_or_substitution(self):
        local = self.root / "commands.json"
        fixture.write(local, SAMPLE)
        with patch.object(box, "supervise", side_effect=AssertionError("unexpected dispatch")):
            with self.assertRaises(ValueError):
                self.prepare()
            with self.assertRaises(ValueError):
                self.review()
            self.policy_file(**self.scope)
            with self.assertRaises(JobError):
                self.life.prepare_cli(self.jid, policy=self.grant, profile=local, command_id="demo")
            for edit in (dict(profile_sha256=digest(b"local")), dict(argv=["demo"]), dict(revoked=True)):
                self.policy_file(**dict(self.scope, **edit))
                with self.assertRaises(ValueError):
                    self.review()
            self.policy_file(**self.scope)
            plan = self.review()
            self.assertEqual(parse(plan)["schema_version"], cli.PUBLISHED_PLAN)
            fixture.write(self.retained, encode(parse(self.original)["target_policy"]))
            with self.assertRaises(ValueError):
                self.invoke(plan)
            fixture.write(self.retained, self.original)
            with self.assertRaises(JobError):
                self.invoke(plan)
            self.retained.unlink()
            with self.assertRaises((OSError, ValueError)):
                self.life.cli_commands(self.jid)
            self.retained.symlink_to(local)
            with self.assertRaises(ValueError):
                self.review()

    def test_policy_change_at_dispatch_and_withdrawal(self):
        self.policy_file(**self.scope)
        plan = self.review()
        append = cli._append

        def change(owner, kind, row):
            append(owner, kind, row)
            if kind == "CLI_DISPATCH":
                fixture.write(self.retained, self.original + b" ")

        with patch.object(cli, "_append", change):
            summary, data = self.invoke(plan)
        self.assertEqual(summary["result"], cli._outcome("DISPATCH_DENIED"))
        self.assertIsNone(data)
        fixture.write(self.retained, self.original)
        pending = self.review()
        for index in (2, 3):
            self.refresh(index)
            with patch.object(box, "supervise", side_effect=AssertionError("withdrawn")):
                if index == 2:
                    with self.assertRaises(ValueError):
                        self.invoke(pending)
                with self.assertRaises(ValueError):
                    self.review()
                with self.assertRaises(ValueError):
                    self.life.cli_commands(self.jid)
            self.assertEqual(self.life.cli_status(summary["run_id"]), summary)

    def test_interruption_never_relaunches(self):
        self.policy_file(**self.scope)
        rid = self.process("lost", 83, command="demo")
        self.retained.unlink()
        self.grant.unlink()
        fresh = Lifecycle(self.reopen())
        with patch.object(box, "supervise", side_effect=AssertionError("retry")):
            summary = fresh.reconcile_cli(rid)
            self.assertEqual(summary["result"], cli._outcome("OUTCOME_UNKNOWN"))
            self.assertEqual(fresh.reconcile_cli(rid), summary)


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]], verbosity=2)
