"""Real SQLite and filesystem recovery, synthetic fetch/build."""
import os
from pathlib import Path
import shutil
import sqlite3
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch
from uuid import uuid4

from proposal import encode_proposal,digest
from rgd_registry import core as legacy
from test_registry import make_fake_source
from test_installation import inputs
from rgd_module_manager import installation as inst,native_legacy as native
from rgd_module_manager.jobs import JobJournal,JobError

class JobTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name);self.item=legacy.catalog()[0]
        self.key=self.item["id"],self.item["version"]
        self.engine=inst.InstallationEngine(self.root)
        self.journal=JobJournal.initialize(self.engine)
        self.final=native._install_location(self.item,self.root)
        self.args=inputs(self.root,self.item);self.plan=self.engine.prepare(**self.args)
        self.confirm=inst.approval_phrase(self.plan);self.jid=uuid4().hex
    def reopen(self):return JobJournal(inst.InstallationEngine(self.root))
    def submit(self):
        return self.journal.submit(job_id=self.jid,plan_raw=self.plan,confirmation=self.confirm,**self.args)
    def run_job(self,journal=None):
        return (journal or self.journal).run(self.jid,confirmation=self.confirm,**self.args)
    def crash(self,where):
        script="""import os,sys
from pathlib import Path
from unittest.mock import patch
from rgd_registry import core as legacy
from rgd_module_manager import installation as i,native_legacy as n
from rgd_module_manager.jobs import JobJournal
from test_registry import make_fake_source
from test_installation import inputs
root=Path(sys.argv[1]);jid=sys.argv[2];where=sys.argv[3]
item=legacy.catalog()[0];engine=i.InstallationEngine(root);journal=JobJournal(engine)
args=inputs(root,item);plan=engine.prepare(**args)
kw={**args,'confirmation':i.approval_phrase(plan)}
if where=='before':
    with patch.object(engine,'apply',side_effect=lambda **a:os._exit(71)):journal.run(jid,**kw)
elif where=='stage':
    with patch.object(n,'_fetch_pinned',side_effect=make_fake_source),patch.object(i,'publish_noreplace',side_effect=lambda *a:os._exit(72)):
        journal.run(jid,**kw)
elif where=='after':
    real=i.fsync_dir
    def after(path):
        real(path)
        if (path/item['version']/'manager-receipt.json').is_file():os._exit(73)
    with patch.object(n,'_fetch_pinned',side_effect=make_fake_source),patch.object(i,'fsync_dir',side_effect=after):
        journal.run(jid,**kw)
elif where=='busy':
    try:journal.run(jid,**kw)
    except Exception as e:print(str(e));sys.exit(74)
sys.exit(99)
"""
        return subprocess.run([sys.executable,"-c",script,str(self.root),self.jid,where],
                              capture_output=True,text=True,timeout=30)
    def test_explicit_initialization_and_no_auto_recreate(self):
        with self.assertRaises(JobError):JobJournal.initialize(self.engine)
        self.journal.path.unlink()
        with self.assertRaises(JobError):self.reopen()
        self.assertFalse(self.journal.path.exists())
    def test_durable_queue_reopen_idempotent_no_execution(self):
        with patch.object(native,"_fetch_pinned",side_effect=AssertionError("fetch")):
            first=self.submit()
            self.assertEqual(first,self.submit())
            self.assertEqual(first,self.reopen().get(self.jid))
            self.assertEqual(self.reopen().reconcile(self.jid),first)
        self.assertEqual(first["state"],"QUEUED")
        self.assertFalse(self.final.exists());self.assertFalse(first["auto_retry"])
    def test_conflicting_id_or_second_active_job_denied(self):
        self.submit()
        with self.assertRaisesRegex(JobError,"JOB_IDEMPOTENCY_CONFLICT"):
            self.journal.submit(job_id=self.jid,plan_raw=self.plan+b" ",confirmation=self.confirm,**self.args)
        with self.assertRaisesRegex(JobError,"JOB_ACTIVE"):
            self.journal.submit(job_id=uuid4().hex,plan_raw=self.plan,confirmation=self.confirm,**self.args)
    def test_explicit_cancel_queued_is_terminal(self):
        self.submit()
        self.assertEqual(self.journal.cancel(self.jid)["state"],"CANCELLED")
        self.assertEqual(self.reopen().reconcile(self.jid)["state"],"CANCELLED")
        with self.assertRaisesRegex(JobError,"JOB_NOT_QUEUED"):self.run_job()
    def test_run_requires_current_exact_inputs_and_confirmation(self):
        self.submit()
        with patch.object(native,"_fetch_pinned",side_effect=AssertionError("fetch")):
            with self.assertRaisesRegex(JobError,"JOB_APPROVAL_MISMATCH"):
                self.journal.run(self.jid,confirmation="INSTALL",**self.args)
            with self.assertRaisesRegex(JobError,"JOB_APPROVAL_MISMATCH"):
                self.journal.run(self.jid,confirmation=self.confirm,
                                 **{**self.args,"policy_raw":self.args["policy_raw"]+b" "})
        self.assertEqual(self.reopen().get(self.jid)["state"],"QUEUED")
    def test_real_transaction_receipt_committed_and_history_separate(self):
        self.submit()
        with patch.object(native,"_fetch_pinned",side_effect=make_fake_source):
            result=self.run_job()
        self.assertEqual(result["state"],"SUCCEEDED")
        self.assertEqual(result["receipt_sha256"],digest(encode_proposal(self.engine.receipt(*self.key))))
        self.assertEqual(self.reopen().reconcile(self.jid),result)
        (self.final/"source/src/marker.txt").write_text("altered")
        self.assertEqual(self.engine.status(*self.key)["state"],"tampered")
        self.assertEqual(self.reopen().get(self.jid)["state"],"SUCCEEDED")
        self.assertFalse(result["grants_authority"])
    def test_engine_failure_no_final_is_failed_and_not_retried(self):
        self.submit()
        with patch.object(native,"_fetch_pinned",side_effect=native.RegistryError("fixture")):
            result=self.run_job()
        self.assertEqual(result["state"],"FAILED")
        self.assertFalse(self.final.exists())
        with patch.object(native,"_fetch_pinned",side_effect=AssertionError("retry")):
            self.assertEqual(self.reopen().reconcile(self.jid),result)
        with self.assertRaisesRegex(JobError,"JOB_NOT_QUEUED"):self.run_job()
    def test_process_contention_preserves_queue(self):
        self.submit()
        with self.journal._coordinator():r=self.crash("busy")
        self.assertEqual(r.returncode,74,r.stderr)
        self.assertIn("JOB_BUSY",r.stdout)
        self.assertEqual(self.reopen().get(self.jid)["state"],"QUEUED")
    def test_process_exit_before_install_reconciles_interrupted(self):
        self.submit();r=self.crash("before")
        self.assertEqual(r.returncode,71,r.stderr)
        j=self.reopen();self.assertEqual(j.get(self.jid)["state"],"RUNNING")
        with patch.object(native,"_fetch_pinned",side_effect=AssertionError("replay")):
            self.assertEqual(j.reconcile(self.jid)["state"],"INTERRUPTED")
        self.assertFalse(self.final.exists())
    def test_process_exit_before_rename_requires_review_and_preserves_stage(self):
        self.submit();r=self.crash("stage");self.assertEqual(r.returncode,72,r.stderr)
        j=self.reopen();self.assertEqual(j.reconcile(self.jid)["state"],"RECOVERY_REQUIRED")
        stages=list(self.final.parent.glob(inst.STAGE_PREFIX+"*"))
        self.assertEqual(len(stages),1)
        self.assertEqual(j.reconcile(self.jid)["state"],"RECOVERY_REQUIRED")
        self.assertTrue(stages[0].is_dir())
        # Explicit test-owner cleanup of a known dead synthetic child only.
        shutil.rmtree(stages[0])
        self.assertEqual(j.reconcile(self.jid)["state"],"INTERRUPTED")
    def test_process_exit_after_durable_commit_recovers_without_fetch(self):
        self.submit();r=self.crash("after");self.assertEqual(r.returncode,73,r.stderr)
        j=self.reopen();self.assertEqual(j.get(self.jid)["state"],"RUNNING")
        with patch.object(native,"_fetch_pinned",side_effect=AssertionError("replay")):
            result=j.reconcile(self.jid)
        self.assertEqual(result["state"],"SUCCEEDED")
        self.assertEqual(result["receipt_sha256"],digest(encode_proposal(self.engine.receipt(*self.key))))
    def test_reconciliation_refuses_busy_installer(self):
        self.submit();self.assertEqual(self.crash("before").returncode,71)
        j=self.reopen()
        with inst.writer_lock(self.root):
            with self.assertRaisesRegex(inst.InstallError,"INSTALL_BUSY"):j.reconcile(self.jid)
        self.assertEqual(j.get(self.jid)["state"],"RUNNING")
    def test_other_plan_receipt_cannot_complete_job(self):
        self.submit();self.assertEqual(self.crash("before").returncode,71)
        args={**self.args,"policy_raw":self.args["policy_raw"]+b" "}
        plan=self.engine.prepare(**args)
        with patch.object(native,"_fetch_pinned",side_effect=make_fake_source):
            self.engine.apply(**args,plan_raw=plan,confirmation=inst.approval_phrase(plan))
        self.assertEqual(self.reopen().reconcile(self.jid)["state"],"RECOVERY_REQUIRED")
    def test_immutable_events_and_missing_schema_fail_closed(self):
        self.submit()
        with sqlite3.connect(self.journal.path) as db:
            with self.assertRaises(sqlite3.IntegrityError):db.execute("UPDATE events SET state='SUCCEEDED'")
            db.execute("DROP TRIGGER events_no_update")
        with self.assertRaisesRegex(JobError,"JOB_JOURNAL_SCHEMA"):self.reopen()

if __name__=="__main__":unittest.main(verbosity=2)
