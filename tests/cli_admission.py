"""D.4I. Declare two commands against the same installed D.4G Foundation release."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import unittest
from unittest.mock import patch

from jsonschema import Draft202012Validator
from proposal import digest, encode_proposal as encode, parse

from cli_runtime import EXPECTED, RuntimeCase, box, cli, fixture
from rgd_module_manager import cli_profile as profile
from rgd_module_manager.jobs import JobError
from rgd_module_manager.lifecycle import Lifecycle

ROOT = Path(__file__).resolve().parents[1]
# Independent expectation from #43 demo.synthetic_event(0..3), CognitiveHost.health
# and the four baseline responses in reasoning.py, serialized by __main__.py.
REPLAY = "sha256:88be2a3ac8a7a2962668edba12d5a81863d75541dff19cde8d1614f732a3dc53"
ARGV = ["demo", "--events", "4"]
LIMITS = dict(wall_seconds=6, cpu_seconds=2, address_space_mib=256, output_bytes=2048)


def declaration(sha, **limits):
    return profile.declare(module_id=fixture.KEY[0], module_version=fixture.KEY[1], artifact_sha256=sha,
                           commands={"status": dict(options={}, limits={}),
                                     "demo": dict(options={"events": 4}, limits=dict(LIMITS, **limits))})


class Authoring(unittest.TestCase):
    def test_consumable_schema_and_deterministic_arguments(self):
        Draft202012Validator.check_schema(profile.SCHEMA)
        folder = ROOT / "contracts/cli-runtime/v0.1.0"
        self.assertEqual((folder / "cli-runtime.schema.json").read_bytes(), profile.schema_bytes())
        sample = (folder / "example.json").read_bytes()
        inspected = profile.inspect(sample)
        self.assertEqual(sample, declaration(inspected["artifact_sha256"]))
        self.assertFalse(inspected["grants_authority"])
        # An independent author's module, without a Cognition command list in Manager.
        raw = profile.declare(module_id="com.example.probe", module_version="1.0.0",
                              artifact_sha256=digest(b"wheel"),
                              commands={"inspect": dict(options={"size": 20, "format": "brief"}, limits={})})
        self.assertEqual(profile.inspect(raw)["commands"]["inspect"]["argv"],
                         ["inspect", "--format", "brief", "--size", "20"])

    def test_offline_author_check_without_installer_or_registry(self):
        sample = declaration(digest(b"independent"))
        command = [sys.executable, "-BO" if sys.flags.optimize else "-B",
                   "-m", "rgd_module_manager.cli_profile", "--check"]
        for raw, rc in ((sample, 0), (b'{"bad":"PRIVATE"}', 2)):
            proc = subprocess.run(command, input=raw, cwd="/", capture_output=True, timeout=15,
                                  env=dict(PYTHONPATH=os.environ["PAIRED_CONSUMER"]))
            self.assertEqual(proc.returncode, rc, proc.stderr)
            self.assertEqual(proc.stdout, b"" if rc else encode(profile.inspect(sample)))
            self.assertNotIn(b"PRIVATE", proc.stderr)

    def test_closed_grammar_and_non_negotiable_ceiling(self):
        doc = parse(declaration(digest(b"wheel")))
        valid = doc["commands"]["demo"]
        bad = [dict(doc, **change) for change in (
            dict(grants_authority=True), dict(sandbox="other"), dict(entry_point="forged:main"),
            dict(schema_version="future"), dict(release={"module_id": "unscoped"}), dict(commands={}),
            dict(commands={f"a{i}": valid for i in range(17)}))]
        bad.extend(dict(doc, commands={key: valid}) for key in ("--exec", "/tmp/tool", "A", "two words", "a\n"))
        specs = [dict(valid, **extra) for extra in (
            dict(argv=ARGV), dict(command="sh"), dict(env={}), dict(cwd="/"), dict(options={"--x": 1}),
            dict(options={f"x{i}": i for i in range(5)}))]
        for value in (True, -1, 1000000, None, [], {}, "a b", "../dir", "$HOME", ";", "--flag", "@file", "x\n"):
            specs.append(dict(valid, options={"events": value}))
        for key, value in (("output_bytes", 16385), ("cpu_seconds", 4), ("wall_seconds", 9),
                           ("address_space_mib", 385), ("address_space_mib", 63), ("wall_seconds", True),
                           ("output_bytes", 0), ("network", True), ("subprocesses", True),
                           ("writable_filesystem", True)):
            specs.append(dict(valid, limits={key: value}))
        bad.extend(dict(doc, commands={"demo": spec}) for spec in specs)
        for data in [encode(v) for v in bad] + [b" " * 8193, encode(doc).replace(b'"demo":', b'"demo":{},"demo":')]:
            with self.subTest(data=data), self.assertRaises(ValueError):
                profile.inspect(data)


class Admission(RuntimeCase):
    def setUp(self):
        super().setUp()
        self.path_profile = self.root / "commands.json"
        self.configure(declaration(self.sha))

    def configure(self, raw, **changes):
        fixture.write(self.path_profile, raw)
        scope = dict(schema_version=cli.COMMAND_POLICY, profile_sha256=digest(raw),
                     command_id="demo", argv=ARGV, expected_stdout_sha256=REPLAY)
        self.policy_file(**dict(scope, **changes))

    def review(self, command="demo"):
        return self.life.prepare_cli(self.jid, policy=self.grant, profile=self.path_profile, command_id=command)

    def test_real_owner_replay_status_coexistence_and_durable_evidence(self):
        sample = (ROOT / "contracts/cli-runtime/v0.1.0/example.json").read_bytes()
        self.assertEqual(self.path_profile.read_bytes(), sample)
        rid = self.process("success", 0, command="demo")
        result = self.life.cli_status(rid)
        self.assertEqual(result["schema_version"], cli.COMMAND_RESULT)
        self.assertEqual(result["result"], dict(outcome="SUCCEEDED", stdout_sha256=REPLAY, stdout_bytes=865))
        self.assertEqual(result["argv"], ARGV)
        self.assertEqual(result["profile_sha256"], digest(sample))
        self.assertEqual({k: result["sandbox"][k] for k in LIMITS}, LIMITS)
        self.assertEqual(result["activation"], "HOLD")
        self.assertFalse(result["auto_retry"] or result["auto_start"] or result["grants_authority"])
        self.configure(sample, command_id="status", argv=["status"], expected_stdout_sha256=EXPECTED)
        plan = self.review("status")
        status, response = self.invoke(plan)
        self.assertEqual(status["result"]["stdout_sha256"], EXPECTED)
        self.assertFalse(response["may_actuate"] or response["provider_enabled_by_status"])
        with self.assertRaises(JobError):
            self.invoke(plan)
        self.policy_file()
        legacy, _ = self.invoke(self.prepare())
        self.assertEqual(legacy["schema_version"], cli.RESULT)
        self.assertNotIn("command_id", legacy)
        self.grant.unlink()
        self.path_profile.unlink()
        shutil.rmtree(self.state.parent)
        fresh = Lifecycle(self.reopen())
        for summary in (result, status, legacy):
            self.assertEqual(fresh.cli_status(summary["run_id"]), summary)
        self.assertEqual(fresh.journal.operation(self.jid), self.install)
        self.assertNotIn(b"IDENTITY_UNBOUND", self.journal.path.read_bytes())
        print("DECLARED_COMMAND_PASS", digest(sample), "demo --events 4", REPLAY, "865 bytes", flush=True)

    def test_owner_admits_only_one_exact_command_no_legacy_fallback(self):
        with patch.object(box, "supervise", side_effect=AssertionError("launch")):
            for fn in (self.prepare, lambda: self.review("status"), lambda: self.review("other"),
                       lambda: self.life.prepare_cli(self.jid, policy=self.grant, command_id="demo"),
                       lambda: self.life.prepare_cli(self.jid, policy=self.grant, profile=self.path_profile)):
                with self.assertRaises(ValueError):
                    fn()
            raw = self.path_profile.read_bytes()
            for edit in (dict(argv=["demo"]), dict(argv=["demo", "--events", "5"]), dict(command_id="status"),
                         dict(profile_sha256=digest(b"other")), dict(revoked=True), dict(argv=ARGV+["--flag"])):
                self.configure(raw, **edit)
                with self.subTest(edit=edit), self.assertRaises(ValueError):
                    self.review()
            for edit in (dict(artifact_sha256=digest(b"other")),
                         dict(release=dict(module_id=fixture.KEY[0], module_version="2.0.0"))):
                self.configure(encode(dict(parse(raw), **edit)))
                with self.assertRaises(ValueError):
                    self.review()
            self.policy_file()
            with self.assertRaises(ValueError):
                self.review("status")
            self.policy_file(argv=ARGV)
            with self.assertRaises(ValueError):
                self.prepare()

    def test_replacement_at_review_and_at_dispatch(self):
        plan = self.review()
        with self.assertRaises(JobError):
            self.invoke(encode(dict(parse(plan), argv=["status"])))
        plan = self.review()
        self.configure(declaration(self.sha, wall_seconds=5))
        with patch.object(box, "supervise", side_effect=AssertionError("stale launch")), self.assertRaises(JobError):
            self.invoke(plan)
        plan = self.review()
        record = cli._append

        def replace(owner, kind, row):
            record(owner, kind, row)
            if kind == "CLI_DISPATCH":
                # Even a whitespace change invalidates the selected bytes.
                fixture.write(self.path_profile, self.path_profile.read_bytes() + b" ")

        with patch.object(cli, "_append", replace):
            summary, data = self.invoke(plan)
        self.assertEqual(summary["result"], cli._outcome("DISPATCH_DENIED"))
        self.assertIsNone(data)

    def test_response_budget_and_lost_ack(self):
        self.configure(declaration(self.sha, output_bytes=864))
        summary, data = self.invoke(self.review())
        self.assertEqual(summary["result"], cli._outcome("OUTPUT_LIMIT"))
        self.assertIsNone(data)
        self.configure(declaration(self.sha))
        rid = self.process("lost", 83, command="demo")
        self.path_profile.unlink()
        self.grant.unlink()
        fresh = Lifecycle(self.reopen())
        with patch.object(box, "supervise", side_effect=AssertionError("replay")):
            terminal = fresh.reconcile_cli(rid)
            self.assertEqual(terminal["result"], cli._outcome("OUTCOME_UNKNOWN"))
            self.assertEqual(fresh.reconcile_cli(rid), terminal)
            self.assertEqual(terminal["argv"], ARGV)


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]], verbosity=2)
