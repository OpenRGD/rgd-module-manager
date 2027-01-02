"""D.4G acceptance uses the real D.4E fixture and unmodified Foundation wheels."""
from importlib import metadata
from io import BytesIO
import os
from pathlib import Path
import select
import shutil
import subprocess
import sys
import time
import unittest
from unittest.mock import patch
from uuid import uuid4
from zipfile import ZipFile

from packaging.utils import canonicalize_name

import cli_acquisition as fixture
from proposal import digest, encode_proposal as encode, parse
from rgd_module_manager import installation as inst, wheel_review as review, wheel_stage as stage
from rgd_module_manager.jobs import JobError, JobJournal

KEY = fixture.KEY


class WheelCase(fixture.CliCase):
    def setUp(self):
        super().setUp()
        self.refresh(1)
        self.acquire()
        shutil.rmtree(self.source)
        self.final = self.prefix / "modules" / KEY[0] / KEY[1]
        self.path = self.root / "owner.json"
        now = int(time.time())
        self.policy = dict(schema_version=review.POLICY, module_id=KEY[0], module_version=KEY[1],
                           prefix_sha256=inst.prefix_digest(self.prefix), operator_uid=os.geteuid(),
                           host_id=self.host["host_id"], interpreter_sha256=fixture.PIN,
                           artifact_sha256=self.sha, lock_sha256=digest(self.lock.read_bytes()),
                           extension_sha256=[self.native], owner_policy_sha256=self.owner,
                           not_before=now - 60, expires_at=now + 1800, revoked=False, grants_authority=False)
        fixture.write(self.path, encode(self.policy))
        self.inputs = stage.WheelSource(self.cfg, self.request, self.lock, self.path, fixture.PYTHON)
        self.engine = inst.InstallationEngine.for_wheels(self.prefix, self.inputs)
        self.legacy = self.journal
        self.journal = JobJournal(self.engine)
        self.jid = uuid4().hex
        self.args = self.inputs.inputs()
        self.raw = self.engine.prepare(**self.args)
        self.plan_data = parse(self.raw)

    def tearDown(self):
        self.assertNotIn("rgd_cognition", sys.modules)
        self.assertFalse(list(self.prefix.glob(".cli-probe-*")))

    def approve(self):
        with patch.object(review, "_confirm"):
            auth = review.LocalApproval(self.engine, self.jid, plan_raw=self.raw, **self.args)
        return dict(**self.args, authorize=auth, confirmation=inst.approval_phrase(self.raw))

    def submit(self, args):
        return self.journal.submit(job_id=self.jid, plan_raw=self.raw, **args)

    def reopen(self):
        return JobJournal(inst.InstallationEngine.for_wheels(self.prefix))

    def run_owner(self, boundary, expected_code):
        args = [sys.executable, "-BO" if sys.flags.optimize else "-B", Path(__file__).with_name("wheel_owner.py"),
                self.root, fixture.PYTHON, self.jid, digest(self.raw), boundary]
        phrase = (inst.approval_phrase(self.raw) + " JOB " + self.jid).encode()
        response = phrase if boundary != "deny" else phrase.replace(digest(self.raw).encode(), digest(b"wrong").encode())
        self.terminal(args, expected_code, lambda data: response if phrase in data else None)

    def terminal(self, args, expected_code, reply):
        master, slave = os.openpty()
        self.addCleanup(os.close, master)
        self.addCleanup(os.close, slave)
        env = dict(os.environ, PYTHONPATH=os.environ["PAIRED_CONSUMER"], PIP_NO_INDEX="1")
        with subprocess.Popen(args, env=env, cwd=self.root, stdin=slave, stdout=slave, stderr=slave,
                              start_new_session=True) as proc:
            deadline = time.monotonic() + 90
            output = b""
            answered = False
            try:
                while proc.poll() is None:
                    self.assertLess(time.monotonic(), deadline, output[-1000:])
                    if select.select([master], [], [], 0.1)[0]:
                        output += os.read(master, 8192)
                        if not answered and (response := reply(output)) is not None:
                            os.write(master, response + b"\n")
                            answered = True
                self.assertEqual(proc.returncode, expected_code, output[-1800:])
                self.assertTrue(answered)
            finally:
                if proc.poll() is None:
                    proc.kill()


class WheelInstall(WheelCase):
    def test_isolated_offline_install_and_history(self):
        self.assertEqual(self.journal.list(), [])
        p = self.plan_data
        self.assertEqual(p["mode"], inst.WHEEL_MODE)
        self.assertEqual(p["artifact_sha256"], self.sha)
        self.assertEqual(len(p["wheels"]), 7)
        self.assertEqual(p["extension_sha256"], [self.native])
        args = self.approve()
        row = self.submit(args)
        self.assertEqual(row["state"], "QUEUED")
        self.assertEqual(self.submit(args), row)
        self.assertFalse(self.final.exists())
        result = self.journal.run(self.jid, **args)
        self.assertEqual(result["state"], "SUCCEEDED")
        self.assertEqual(self.submit(args), result)
        with self.assertRaises(JobError):
            self.journal.run(self.jid, **args)
        fresh = self.reopen()
        receipt = fresh.verify_installation(self.jid)
        self.assertEqual(receipt["activation"], "HOLD")
        self.assertFalse(receipt["runtime_evaluated"] or receipt["actuation_enabled"] or receipt["grants_authority"])
        job, raw, submitted, executed = fresh.operation(self.jid)
        self.assertEqual(job, result)
        self.assertEqual(raw, encode(receipt))
        self.assertEqual(submitted, executed)
        self.assertEqual(digest(raw), job["receipt_sha256"])
        self.assertEqual(receipt["publication_receipt_sha256"], digest(encode(self.receipt)))
        self.assertEqual([x.name for x in (self.final / "env/bin").iterdir()], ["python"])
        site = self.final / p["site"]
        # Independent check against the producer bytes. Read metadata without
        # adding the environment to any interpreter's import paths.
        installed = sorted((canonicalize_name(d.name), d.version)
                           for d in metadata.distributions(path=[str(site)]))
        self.assertEqual(installed, sorted((r["name"], r["version"]) for r in p["wheels"]))
        expected = {}
        for wheel in p["wheels"]:
            name = wheel["filename"]
            data = self.materials[KEY][name] if name == self.filename else self.runtime[name]
            with ZipFile(BytesIO(data)) as archive:
                for key in archive.namelist():
                    self.assertNotIn(key, expected)
                    expected[key] = digest(archive.read(key))
        actual = {f.relative_to(site).as_posix(): digest(f.read_bytes()) for f in site.rglob("*") if f.is_file()}
        self.assertEqual(actual, expected)
        self.assertEqual(len(actual) + 1, p["file_count"])
        self.assertEqual((self.final / stage.LINK).resolve(strict=True), fixture.PYTHON)
        self.assertNotIn(str(self.prefix), (self.final / stage.CONFIG).read_text())
        print("FOUNDATION_INSTALLED", self.sha, "WHEELS", len(p["wheels"]), "FILES", p["file_count"],
              "INVENTORY", p["inventory_sha256"], "ACTIVATION", receipt["activation"], flush=True)

    def test_operator_terminal_and_interrupted_before_staging(self):
        self.run_owner("deny", 70)
        self.assertEqual(self.journal.list(), [])
        self.run_owner("running", 73)
        fresh = self.reopen()
        self.assertEqual(fresh.get(self.jid)["state"], "RUNNING")
        self.assertEqual(fresh.reconcile(self.jid)["state"], "INTERRUPTED")
        self.assertFalse(self.final.exists())

    def test_interrupted_stage_requires_owner_inspection(self):
        self.run_owner("stage", 71)
        fresh = self.reopen()
        self.assertFalse(self.final.exists())
        orphan, = self.final.parent.glob(inst.STAGE_PREFIX + "*")
        self.assertEqual(fresh.reconcile(self.jid)["state"], "RECOVERY_REQUIRED")
        self.assertEqual(fresh.reconcile(self.jid)["state"], "RECOVERY_REQUIRED")
        self.assertTrue((orphan / stage.RECEIPT).is_file())
        shutil.rmtree(orphan)  # Simulate the independent owner's disposition.
        self.assertEqual(fresh.reconcile(self.jid)["state"], "INTERRUPTED")

    def test_lost_ack_recovers_without_inbox_policy_catalog_or_review(self):
        self.run_owner("rename", 72)
        self.assertTrue(self.final.is_dir())
        for path in (self.path, self.lock, self.request, self.cfg):
            path.unlink()
        shutil.rmtree(self.dest)
        shutil.rmtree(self.state.parent)
        fresh = self.reopen()
        self.assertEqual(fresh.get(self.jid)["state"], "RUNNING")
        with patch.object(subprocess, "Popen", side_effect=AssertionError("re-execution")):
            result = fresh.reconcile(self.jid)
            self.assertEqual(result["state"], "SUCCEEDED")
            self.assertEqual(fresh.reconcile(self.jid), result)
            self.assertEqual(fresh.verify_installation(self.jid), parse(fresh.operation(self.jid)[1]))

    def test_changed_files_before_recovery_never_promoted(self):
        self.run_owner("rename", 72)
        site = self.final / self.plan_data["site"]
        path, = site.rglob("*.so")
        self.assertEqual(digest(path.read_bytes()), self.native)
        path.write_bytes(b"changed")
        fresh = self.reopen()
        self.assertEqual(fresh.reconcile(self.jid)["state"], "RECOVERY_REQUIRED")
        self.assertIsNone(fresh.operation(self.jid)[1])
        self.assertEqual(path.read_bytes(), b"changed")

    def test_exact_consent_and_no_direct_installer(self):
        args = self.approve()
        pending = dict(job_id=self.jid, plan_raw=self.raw, **args)
        for changes in (dict(authorize=None), dict(authorize=lambda: b"yes"), dict(job_id=uuid4().hex),
                        dict(confirmation="yes"), dict(plan_raw=encode(dict(self.plan_data, activation="START")))):
            with self.assertRaises((JobError, inst.InstallError)):
                self.journal.submit(**{**pending, **changes})
        with self.assertRaises(inst.InstallError):
            self.engine.apply(plan_raw=self.raw, confirmation=args["confirmation"], **self.args)
        args["authorize"].revoke()
        with self.assertRaises(inst.InstallError):
            self.submit(args)
        self.assertEqual(self.journal.list(), [])
        self.assertFalse(self.final.exists())

    def test_queued_reapproval_and_legacy_visibility(self):
        import service_contract
        from rgd_module_manager.service import ManagerService
        args = self.approve()
        self.submit(args)
        legacy = ManagerService(self.legacy.engine, self.legacy)
        for method, params in (("jobs.list", dict(after_job_id=None, limit=32)),
                               ("jobs.get", dict(job_id=self.jid))):
            response = parse(legacy.handle(service_contract.request(uuid4().hex, method, params)))
            if method == "jobs.list":
                self.assertEqual(response["result"]["jobs"], [])
            else:
                self.assertEqual(response["error"]["code"], "NOT_FOUND")
        self.engine = inst.InstallationEngine.for_wheels(self.prefix, self.inputs)
        self.journal = JobJournal(self.engine)
        self.assertEqual(self.journal.reconcile(self.jid)["state"], "QUEUED")
        with self.assertRaises(JobError):
            self.journal.run(self.jid, **args)
        self.assertEqual(self.journal.run(self.jid, **self.approve())["state"], "SUCCEEDED")
        _, _, before, after = self.journal.operation(self.jid)
        self.assertNotEqual(parse(before)["review_id"], parse(after)["review_id"])

    def test_queued_denied_after_withdrawal_or_revocation(self):
        args = self.approve()
        self.submit(args)
        for index in (2, 3):
            self.refresh(index)
            with self.assertRaises(inst.InstallError):
                self.journal.run(self.jid, **args)
        self.assertFalse(self.final.exists())
        self.assertEqual(self.reopen().cancel(self.jid)["state"], "CANCELLED")
        with self.assertRaises(JobError):
            self.journal.run(self.jid, **args)

    def test_owner_policy_and_changed_materials(self):
        for changed in (dict(operator_uid=os.geteuid() + 1), dict(expires_at=int(time.time()) - 1),
                        dict(prefix_sha256=digest(b"other")), dict(revoked=True), dict(allow_build=True),
                        dict(extension_sha256=[]), dict(lock_sha256=digest(b"different"))):
            with self.subTest(change=changed), self.assertRaises(inst.InstallError):
                fixture.write(self.path, encode(dict(self.policy, **changed)))
                self.engine.prepare(**self.inputs.inputs())
        fixture.write(self.path, self.args["policy_raw"])
        args = self.approve()
        self.submit(args)
        wheel = self.dest / self.sha[7:] / self.filename
        wheel.write_bytes(wheel.read_bytes() + b"x")
        with self.assertRaises(inst.InstallError):
            self.journal.run(self.jid, **args)
        self.assertEqual(self.reopen().get(self.jid)["state"], "QUEUED")
        self.assertFalse(self.final.exists())

    def test_policy_change_while_staging_denies_commit(self):
        args = self.approve()
        self.submit(args)
        stage_wheels = stage.stage_wheels

        def revoke(*values):
            stage_wheels(*values)
            fixture.write(self.path, encode(dict(self.policy, revoked=True)))

        with patch.object(stage, "stage_wheels", revoke):
            self.assertEqual(self.journal.run(self.jid, **args)["state"], "FAILED")
        self.assertFalse(self.final.exists())
        self.assertFalse(list(self.final.parent.glob(inst.STAGE_PREFIX + "*")))

    def test_expired_review_and_no_clobber(self):
        args = self.approve()
        self.submit(args)
        with patch.object(review.time, "monotonic", return_value=args["authorize"].review.deadline):
            with self.assertRaises(inst.InstallError):
                args["authorize"].check(self.jid, self.raw)
        with self.assertRaises(inst.InstallError):
            self.journal.run(self.jid, **args)
        replacement = self.approve()
        self.final.mkdir(parents=True, mode=0o700)
        marker = self.final / "unchanged"
        fixture.write(marker, b"prior")
        with self.assertRaises(inst.InstallError):
            self.journal.run(self.jid, **replacement)
        self.assertEqual(marker.read_bytes(), b"prior")
        self.assertEqual(self.journal.get(self.jid)["state"], "QUEUED")

    def test_terminal_success_is_not_current_integrity(self):
        self.run_owner("success", 0)
        journal = self.reopen()
        before = journal.operation(self.jid)
        self.refresh(2)
        self.refresh(3)
        self.assertEqual(journal.verify_installation(self.jid), parse(before[1]))
        extra = self.final / self.plan_data["site"] / "extra.pth"
        extra.touch(mode=0o600)
        with self.assertRaises(inst.InstallError):
            journal.verify_installation(self.jid)
        extra.unlink()
        cfg = self.final / stage.CONFIG
        link = self.final / stage.LINK
        link.unlink()
        link.symlink_to(cfg)
        with self.assertRaises(inst.InstallError):
            journal.verify_installation(self.jid)
        link.unlink()
        link.symlink_to(fixture.PYTHON)
        extra.hardlink_to(cfg)
        with self.assertRaises(inst.InstallError):
            journal.verify_installation(self.jid)
        extra.unlink()
        self.assertEqual(journal.verify_installation(self.jid), parse(before[1]))
        (self.final / stage.RECEIPT).write_bytes(encode(dict(parse(before[1]), activation="START")))
        with self.assertRaises(inst.InstallError):
            journal.verify_installation(self.jid)
        self.assertEqual(self.reopen().operation(self.jid), before)


if __name__ == "__main__":
    unittest.main(argv=[sys.argv[0]], verbosity=2)
