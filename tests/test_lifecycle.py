"""Actual passive child with explicit test-owned launch; no provider execution."""
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from proposal import digest,encode_proposal
from rgd_registry import core as legacy
from test_registry import make_fake_source,make_fake_build
from test_installation import inputs
from rgd_module_manager import installation as inst,native_legacy as native
from rgd_module_manager.jobs import JobJournal,JobError
from rgd_module_manager.lifecycle import Lifecycle,PassiveAdapter,confirmation,POLICY

class LifecycleTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.item=legacy.catalog()[0];self.key=self.item["id"],self.item["version"]
        self.engine=inst.InstallationEngine(self.root)
        self.journal=JobJournal.initialize(self.engine);self.life=Lifecycle(self.journal)
        self.children=[];self.addCleanup(self.cleanup)
    def cleanup(self):
        for child in self.children:
            if child.poll() is None:child.kill();child.wait(timeout=5)
            if child.stdout:child.stdout.close()
        if self.life._pidfd is not None:
            os.close(self.life._pidfd);self.life._pidfd=None
    def installed(self,mode="build"):
        args=inputs(self.root,self.item,mode)
        with patch.object(native,"_host",return_value="linux-x86_64"),\
             patch.object(native,"_fetch_pinned",side_effect=make_fake_source),\
             patch.object(native,"_run",side_effect=make_fake_build):
            plan=self.engine.prepare(**args)
            return self.engine.apply(**args,plan_raw=plan,confirmation=inst.approval_phrase(plan))
    def policy(self,receipt,**kw):
        return encode_proposal({"schema_version":POLICY,
            "prefix_sha256":inst.prefix_digest(self.root),"module_id":self.key[0],"module_version":self.key[1],
            "receipt_sha256":digest(encode_proposal(receipt)),"adapter_id":"org.example.passive-fixture",
            "allow_enable":True,"allow_start":True,"grants_authority":False,**kw})
    def adapter(self,*,mode="long",health="healthy"):
        def launch():
            scripts={
                "long":"import time;print('ready',flush=True);time.sleep(60)",
                "fail":"import time,sys;print('ready',flush=True);time.sleep(.2);sys.exit(7)",
                "ignore":"import signal,time;signal.signal(signal.SIGTERM,signal.SIG_IGN);print('ready',flush=True);time.sleep(3)"}
            child=subprocess.Popen([sys.executable,"-u","-c",scripts[mode]],
                                   stdout=subprocess.PIPE,stderr=subprocess.DEVNULL)
            self.children.append(child)
            self.assertTrue(select.select([child.stdout],[],[],5)[0],"fixture readiness timeout")
            self.assertEqual(child.stdout.readline(),b"ready\n")
            return child
        def probe(child):
            self.assertIn(child,self.children)
            return health
        return PassiveAdapter("org.example.passive-fixture",launch,probe)
    def enable(self,raw):
        return self.life.enable(raw,confirm=confirmation("ENABLE",raw))
    def start(self,raw,adapter=None):
        return self.life.start(raw,adapter=adapter or self.adapter(),confirm=confirmation("START",raw))
    def test_absent_and_source_only_never_operational(self):
        s=self.life.status(*self.key)
        self.assertEqual(s["installation"],"absent");self.assertEqual(s["activation"],"disabled")
        self.assertEqual(s["execution"],"unknown")
        raw=self.policy(self.installed("source_only"))
        with self.assertRaisesRegex(JobError,"LIFECYCLE_RECEIPT_MISMATCH"):self.enable(raw)
        s=self.life.status(*self.key)
        self.assertEqual(s["installation"],"source_only")
        self.assertEqual(s["operational_status"],"NOT_ESTABLISHED")
    def test_ready_not_enabled_running_or_healthy(self):
        self.installed();s=self.life.status(*self.key)
        self.assertEqual((s["installation"],s["integrity"]),("present","verified_local"))
        self.assertEqual((s["activation"],s["execution"],s["health"]),("disabled","unknown","unknown"))
        self.assertFalse(s["provider_binary_execution_verified"])
    def test_enable_persists_without_start_and_disable_explicit(self):
        raw=self.policy(self.installed())
        s=self.enable(raw);self.assertEqual(s["activation"],"enabled")
        self.assertEqual(s["health"],"unknown")
        other=Lifecycle(JobJournal(self.engine))
        self.assertEqual(other.status(*self.key)["activation"],"enabled")
        self.assertEqual(other.status(*self.key)["execution"],"unknown")
        self.assertEqual(self.children,[])
        other.disable(raw,confirm=confirmation("DISABLE",raw))
        self.assertEqual(self.life.status(*self.key)["activation"],"disabled")
    def test_enable_denied_or_wrong_confirmation(self):
        receipt=self.installed();raw=self.policy(receipt,allow_enable=False)
        with self.assertRaisesRegex(JobError,"LIFECYCLE_ENABLE_DENIED"):self.enable(raw)
        raw=self.policy(receipt)
        with self.assertRaisesRegex(JobError,"LIFECYCLE_CONFIRMATION_REQUIRED"):
            self.life.enable(raw,confirm="ENABLE")
        self.assertEqual(self.life.status(*self.key)["activation"],"disabled")
    def test_start_requires_enabled_config_and_exact_independent_policy(self):
        raw=self.policy(self.installed(),allow_start=False)
        with self.assertRaisesRegex(JobError,"LIFECYCLE_START_DENIED"):self.start(raw)
        self.enable(raw)
        with self.assertRaisesRegex(JobError,"LIFECYCLE_START_DENIED"):self.start(raw)
        self.assertEqual(self.children,[])
    def test_wrong_adapter_and_stale_policy_do_not_launch(self):
        raw=self.policy(self.installed());self.enable(raw)
        bad=PassiveAdapter("org.other.passive-fixture",lambda:None,lambda _:None)
        with self.assertRaisesRegex(JobError,"LIFECYCLE_START_DENIED"):self.start(raw,bad)
        with self.assertRaisesRegex(JobError,"LIFECYCLE_START_DENIED"):self.start(raw+b" ")
        self.assertEqual(self.children,[])
    def test_real_child_running_not_health_until_current_probe(self):
        raw=self.policy(self.installed());self.enable(raw);s=self.start(raw)
        self.assertEqual(s["execution"],"running");self.assertEqual(s["health"],"unknown")
        self.assertEqual(s["operational_status"],"NOT_ESTABLISHED")
        current=self.life.status(*self.key,probe=True)
        self.assertEqual(current["health"],"healthy")
        self.assertEqual(current["operational_status"],"SCOPED_ADAPTER_HEALTHY")
        self.assertFalse(current["provider_binary_execution_verified"])
        for field in ("physical_operation_verified","actuation_enabled","grants_authority","auto_start"):
            self.assertFalse(current[field])
        self.assertEqual(self.life.status(*self.key)["health"],"unknown")
        with self.assertRaisesRegex(JobError,"LIFECYCLE_RECOVERY_OR_STOP_REQUIRED"):
            self.life.disable(raw,confirm=confirmation("DISABLE",raw))
        self.assertEqual(self.life.stop(s["run_id"]),"EXITED")
        stopped=self.life.status(*self.key)
        self.assertEqual(stopped["execution"],"stopped")
        self.assertEqual(stopped["activation"],"enabled")
        self.assertEqual(stopped["operational_status"],"NOT_ESTABLISHED")
    def test_unhealthy_probe_separate_from_running(self):
        raw=self.policy(self.installed());self.enable(raw)
        s=self.start(raw,self.adapter(health="unhealthy"))
        current=self.life.status(*self.key,probe=True)
        self.assertEqual((current["execution"],current["health"]),("running","unhealthy"))
        self.assertEqual(current["operational_status"],"NOT_ESTABLISHED")
        self.life.stop(s["run_id"])
    def test_second_supervisor_never_adopts_pid_or_starts_duplicate(self):
        raw=self.policy(self.installed());self.enable(raw);s=self.start(raw)
        reopened=Lifecycle(JobJournal(self.engine))
        state=reopened.status(*self.key,probe=True)
        self.assertEqual((state["execution"],state["health"]),("unknown","unknown"))
        self.assertTrue(state["recovery_required"])
        with self.assertRaisesRegex(JobError,"LIFECYCLE_OWNED_CHILD_REQUIRED"):
            reopened.stop(s["run_id"])
        with self.assertRaisesRegex(JobError,"LIFECYCLE_RECOVERY_OR_STOP_REQUIRED"):
            reopened.start(raw,adapter=self.adapter(),confirm=confirmation("START",raw))
        self.assertEqual(len(self.children),1)
        self.life.stop(s["run_id"])
        self.assertEqual(reopened.status(*self.key)["execution"],"stopped")
    def test_natural_failure_persisted_no_restart(self):
        raw=self.policy(self.installed());self.enable(raw)
        self.start(raw,self.adapter(mode="fail"));self.children[0].wait(timeout=5)
        self.assertTrue(self.life.reap())
        self.assertEqual(Lifecycle(JobJournal(self.engine)).status(*self.key)["execution"],"failed")
        self.assertEqual(len(self.children),1)
    def test_stop_timeout_is_stopping_not_stopped_or_healthy(self):
        raw=self.policy(self.installed());self.enable(raw);s=self.start(raw,self.adapter(mode="ignore"))
        self.assertEqual(self.life.stop(s["run_id"],timeout=1),"STOP_NOT_CONFIRMED")
        obs=self.life.status(*self.key,probe=True)
        self.assertEqual(obs["execution"],"stopping");self.assertEqual(obs["health"],"unknown")
        self.children[0].wait(timeout=5);self.life.reap()
        self.assertEqual(self.life.status(*self.key)["execution"],"stopped")
    def test_tamper_invalidates_enable_binding_but_owned_child_can_stop(self):
        raw=self.policy(self.installed());self.enable(raw);s=self.start(raw)
        final=native._install_location(self.item,self.root)
        (final/"bin"/self.item["distribution"]["binary"]).write_bytes(b"tampered")
        obs=self.life.status(*self.key,probe=True)
        self.assertEqual((obs["integrity"],obs["activation"]),("mismatch","unknown"))
        self.assertEqual(obs["health"],"unknown")
        self.assertEqual(self.life.stop(s["run_id"]),"EXITED")
    def test_launch_intent_persists_on_crash_before_spawn_no_auto_clear(self):
        raw=self.policy(self.installed());self.enable(raw)
        script="""import os,sys
from pathlib import Path
from rgd_module_manager.installation import InstallationEngine
from rgd_module_manager.jobs import JobJournal
from rgd_module_manager.lifecycle import Lifecycle,PassiveAdapter,confirmation
root=Path(sys.argv[1]);raw=bytes.fromhex(sys.argv[2])
life=Lifecycle(JobJournal(InstallationEngine(root)))
life.start(raw,adapter=PassiveAdapter('org.example.passive-fixture',lambda:os._exit(76),lambda _: 'unknown'),confirm=confirmation('START',raw))
"""
        p=subprocess.run([sys.executable,"-c",script,str(self.root),raw.hex()],capture_output=True,timeout=20)
        self.assertEqual(p.returncode,76,p.stderr.decode())
        other=Lifecycle(JobJournal(self.engine));s=other.status(*self.key)
        self.assertTrue(s["recovery_required"]);self.assertEqual(s["execution"],"unknown")
        with self.assertRaisesRegex(JobError,"LIFECYCLE_RECOVERY_OR_STOP_REQUIRED"):
            other.start(raw,adapter=self.adapter(),confirm=confirmation("START",raw))
        self.assertEqual(self.children,[])

if __name__=="__main__":unittest.main(verbosity=2)
