"""Install the real Profile closure in disposable prefixes with temporary org.example authority."""
from dataclasses import replace
from importlib import metadata
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
import unittest
from unittest.mock import patch
from uuid import uuid4

import application_acquisition as fixture
import application_session
from owner_terminal import terminal
from proposal import digest, encode_proposal as encode, parse
from rgd_module_manager import cli_execution, installation as inst, wheel_review as review, wheel_stage as stage
from rgd_module_manager.jobs import JobError, JobJournal

# Test the installed, unmodified Profile verifier in a separate process.
# No user input, service, CLI invocation or browser. No source tree on sys.path.
CHECK = """
from pathlib import Path
import sys
site = Path(sys.argv[1])
if sys.path.count(str(site)) != 1:
    raise RuntimeError("The installed interpreter must select one site")
from rgd_profile.core_adapter import CoreAdapter, CoreError
try:
    CoreAdapter()
except CoreError:
    pass
else:
    raise RuntimeError("Unexpected VCS identity")
try:
    adapter = CoreAdapter(build_receipt=sys.argv[2])
except CoreError:
    if sys.argv[3] != "reject":
        raise
else:
    if sys.argv[3] != "match" or adapter.package_root != site:
        raise RuntimeError("Wrong receipt or location")
"""


class Installation(fixture.ReleaseWorkspace):
    def setUp(self):
        super().setUp()
        self.update("published")
        report = self.acquire()
        shutil.rmtree(self.source)
        owner = self.selection.publication
        now = int(time.time())
        self.policy = dict(schema_version=review.APPLICATION_POLICY,
                           module_id=owner.module_id, module_version=owner.module_version,
                           prefix_sha256=inst.prefix_digest(self.prefix), lock_sha256=report["lock_sha256"],
                           operator_uid=os.geteuid(), host_id=self.host["host_id"], interpreter_sha256=fixture.PIN,
                           artifact_sha256=report["publication"]["artifact_sha256"], extension_sha256=[],
                           owner_policy_sha256=digest(self.owner_bytes), not_before=now - 60,
                           expires_at=now + 1800, revoked=False, grants_authority=False)
        self.path = fixture.write(self.root / "install-policy.json", encode(self.policy))
        self.inputs = stage.WheelSource(self.reader.config, self.request, self.lock, self.path, fixture.EXE, self.owner)
        self.engine = inst.InstallationEngine.for_wheels(self.prefix, self.inputs)
        self.journal = JobJournal.initialize(self.engine)
        self.args = self.inputs.inputs()
        self.jid = uuid4().hex
        self.raw = self.engine.prepare(**self.args)
        self.plan = parse(self.raw)
        self.final = self.prefix / "modules" / owner.module_id / owner.module_version
        self.site = self.final / self.plan["site"]

    def tearDown(self):
        self.assertFalse({"openrgd", "rgd_profile", "tools.application_publication", "rgd_registry"} & set(sys.modules))
        self.assertFalse(list(self.prefix.glob(".cli-probe-*")))

    def fresh(self, *, historical=False):
        return JobJournal(inst.InstallationEngine.for_wheels(self.prefix, None if historical else self.inputs))

    def owner_process(self, boundary, expected):
        phrase = (inst.approval_phrase(self.raw) + " JOB " + self.jid).encode()
        response = phrase if boundary != "deny" else phrase.replace(digest(self.raw).encode(), digest(b"other").encode())
        command = [sys.executable, "-BO" if sys.flags.optimize else "-B", Path(__file__).with_name("wheel_owner.py"),
                   self.root, fixture.EXE, self.jid, digest(self.raw), boundary, "application"]
        terminal(self, command, expected, lambda data: response if phrase in data else None, os.environ["PYTHONPATH"])

    def adapter(self, raw, expected):
        path = fixture.write(self.root / "handoff.json", raw)
        try:
            subprocess.run([self.final / "env/bin/python", "-IB", "-c", CHECK, self.site, path, expected],
                           env={"PATH": os.defpath, "HOME": str(self.root)}, cwd=self.root, timeout=30, check=True)
        finally:
            path.unlink()

    def test_owner_terminal_install_and_receipt(self):
        self.owner_process("deny", 70)
        self.assertFalse(self.journal.list())
        self.assertFalse(self.final.exists())
        self.owner_process("install", 0)
        history = self.fresh(historical=True)
        job, raw, submit, run = history.operation(self.jid)
        self.assertEqual(job["state"], "SUCCEEDED")
        self.assertEqual(history.verify_installation(self.jid), parse(raw))
        self.assertEqual(parse(raw)["schema_version"], review.APPLICATION_RECEIPT)
        self.assertEqual(parse(raw)["activation"], "HOLD")
        self.assertEqual(self.plan["file_count"], 734)
        self.assertEqual(sorted((p.name.lower().replace("_", "-"), p.version) for p in metadata.distributions(path=[str(self.site)])),
                         sorted((p["name"], p["version"]) for p in self.plan["wheels"]))
        self.assertEqual(len(self.plan["wheels"]), 10)
        self.assertEqual([x.name for x in (self.final / "env/bin").iterdir()], ["python"])
        self.assertFalse(list(self.site.rglob("direct_url.json")))
        self.assertFalse(list(self.site.rglob("*.pyc")))
        with self.assertRaises(ValueError):
            history.companion_receipt(self.jid)
        with self.assertRaisesRegex(JobError, "CLI_WHEEL_REQUIRED"):
            cli_execution._bound(dict(plan_raw=self.raw), job)
        handoff = self.fresh().companion_receipt(self.jid)
        doc = application_session.companion(handoff, expected_sha256=digest(handoff))
        self.assertEqual(doc["installation_receipt_sha256"], digest(raw))
        self.assertEqual(doc["submit_proof_sha256"], digest(submit))
        self.assertEqual(doc["run_proof_sha256"], digest(run))
        self.assertEqual((doc["job_id"], doc["event_sequence"]), (self.jid, job["event_sequence"]))
        self.assertEqual(doc["inventory_sha256"], "sha256:1ff98219182399bf23931965c19cb698ec3a79b0680e2481e109bf1a162d9fab")
        self.assertEqual(len(doc["source_files"]), 104)
        self.assertFalse(doc["grants_authority"])
        self.adapter(handoff, "match")
        self.adapter(encode(dict(doc, source_files={})), "reject")
        self.assertEqual(self.fresh().companion_receipt(self.jid), handoff)
        self.assertEqual(self.journal.verify_installation(self.jid), parse(raw))
        print("APPLICATION_INSTALL_PASS 10 wheels, 733 site files, 104 Core, Profile adapter match, inactive")

    def test_interruption_after_rename_and_current_rights(self):
        self.owner_process("rename", 72)
        self.assertEqual(self.fresh().get(self.jid)["state"], "RUNNING")
        with self.assertRaises(JobError):
            self.fresh().companion_receipt(self.jid)
        # Reconciliation must see a current, independently selected publication.
        self.assertEqual(self.fresh(historical=True).reconcile(self.jid)["state"], "RECOVERY_REQUIRED")
        with patch.object(inst, "publish_noreplace", side_effect=AssertionError("automatic retry")):
            job = self.fresh().reconcile(self.jid)
        self.assertEqual(job["state"], "SUCCEEDED")
        self.assertEqual(self.fresh().reconcile(self.jid), job)
        handoff = self.fresh().companion_receipt(self.jid)
        self.adapter(handoff, "match")
        history = self.journal.operation(self.jid)
        for file in ("openrgd/commands/alive.py", "typer/.agents/skills/typer/SKILL.md", "rgd_profile/static/app.js"):
            target = self.site / file
            data = target.read_bytes()
            target.write_bytes(bytes([data[0] ^ 1]) + data[1:])
            with self.assertRaises(ValueError):
                self.fresh().companion_receipt(self.jid)
            if file.startswith("openrgd/"):
                self.adapter(handoff, "reject")
            target.write_bytes(data)
        self.assertEqual(self.journal.companion_receipt(self.jid), handoff)
        for phase in ("withdrawn", "revoked"):
            self.update(phase)
            with self.assertRaises(ValueError):
                self.fresh().companion_receipt(self.jid)
            self.assertEqual(self.fresh(historical=True).operation(self.jid), history)
            self.assertEqual(self.fresh(historical=True).verify_installation(self.jid), parse(history[1]))
        print("APPLICATION_RECOVERY_PASS rename, no retry, history preserved, live handoff denied")

    def test_interruption_before_publish_never_exposes_receipt(self):
        self.owner_process("stage", 71)
        self.assertFalse(self.final.exists())
        self.assertEqual(self.fresh().reconcile(self.jid)["state"], "RECOVERY_REQUIRED")
        self.assertIsNone(self.fresh().operation(self.jid)[1])
        with self.assertRaises(JobError):
            self.fresh().companion_receipt(self.jid)

    def test_policy_scope_cancel_and_idempotency(self):
        for changed in (dict(schema_version=review.POLICY), dict(revoked=True), dict(operator_uid=0),
                        dict(owner_policy_sha256=digest(b"other")), dict(artifact_sha256=digest(b"other")),
                        dict(extension_sha256=[digest(b"unsupported")])):
            fixture.write(self.path, encode(dict(self.policy, **changed)))
            with self.assertRaises(inst.InstallError):
                self.engine.prepare(**self.inputs.inputs())
        fixture.write(self.path, self.args["policy_raw"])
        # Even pinning the substituted v0.1 owner file cannot admit an offline release.
        offline = encode(dict(schema_version=fixture.app.OWNER, grants_authority=False, **vars(self.offline.publication)))
        fixture.write(self.owner, offline)
        fixture.write(self.path, encode(dict(self.policy, owner_policy_sha256=digest(offline))))
        with self.assertRaisesRegex(inst.InstallError, "APPLICATION_RELEASE_REQUIRED"):
            self.engine.prepare(**self.inputs.inputs())
        fixture.write(self.owner, self.owner_bytes)
        fixture.write(self.path, self.args["policy_raw"])
        with self.assertRaises(JobError):
            self.journal.submit(job_id=self.jid, plan_raw=self.raw, confirmation=inst.approval_phrase(self.raw), **self.args)
        with patch.object(review, "_confirm"):
            owner = review.LocalApproval(self.engine, self.jid, plan_raw=self.raw, **self.args)
        args = dict(**self.args, authorize=owner, confirmation=inst.approval_phrase(self.raw))
        row = self.journal.submit(job_id=self.jid, plan_raw=self.raw, **args)
        self.assertEqual(self.journal.submit(job_id=self.jid, plan_raw=self.raw, **args), row)
        owner.revoke()
        with self.assertRaises(ValueError):
            self.journal.run(self.jid, **args)
        self.assertEqual(self.fresh().cancel(self.jid)["state"], "CANCELLED")
        self.assertFalse(self.final.exists())

    def test_drift_at_commit_refuses_final(self):
        with patch.object(review, "_confirm"):
            owner = review.LocalApproval(self.engine, self.jid, plan_raw=self.raw, **self.args)
        args = dict(**self.args, authorize=owner, confirmation=inst.approval_phrase(self.raw))
        self.journal.submit(job_id=self.jid, plan_raw=self.raw, **args)
        stage_wheels = stage.stage_wheels

        def change_owner(path, bundle):
            stage_wheels(path, bundle)
            fixture.write(self.owner, b"{}")

        with patch.object(stage, "stage_wheels", side_effect=change_owner):
            result = self.journal.run(self.jid, **args)
        self.assertEqual(result["state"], "FAILED")
        self.assertIsNone(result["receipt_sha256"])
        self.assertFalse(self.final.exists())
        self.assertFalse(list(self.final.parent.glob(inst.STAGE_PREFIX + "*")))


if __name__ == "__main__":
    unittest.main(verbosity=2)
