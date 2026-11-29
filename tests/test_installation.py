"""EXT-01C.3: real private filesystem transactions, synthetic build/fetch only."""
from copy import deepcopy
import inspect
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from proposal import encode_proposal,digest,parse
from rgd_registry import core as legacy
from test_registry import make_fake_source,make_fake_build
from rgd_module_manager import native_legacy as native
from rgd_module_manager import installation as inst

def inputs(prefix,item,mode="source_only"):
    policy=encode_proposal({"schema_version":inst.POLICY,
        "prefix_sha256":inst.prefix_digest(prefix),"allowed_releases":[{
            "module_id":item["id"],"module_version":item["version"],
            "descriptor_sha256":digest(encode_proposal(item)),"modes":[mode]}],
        "allow_build_scripts":mode=="build","grants_authority":False})
    request=encode_proposal({"schema_version":inst.REQUEST,"module_id":item["id"],
        "module_version":item["version"],"mode":mode,"grants_authority":False})
    return {"policy_raw":policy,"request_raw":request}

class ExtractionTests(unittest.TestCase):
    def test_native_helpers_exact(self):
        names=("_read_json","_check_identity","_install_location","_digest","_source_tree_digest",
            "_run","_fetch_pinned","_verify_upstream_manifest","_host","_install_metadata")
        for name in names:
            with self.subTest(name=name):
                self.assertEqual(inspect.getsource(getattr(native,name)).strip(),
                                 inspect.getsource(getattr(legacy,name)).strip())
        marker="    if final.is_symlink():"
        a=inspect.getsource(native.inspect_at);b=inspect.getsource(legacy.status_of)
        self.assertEqual(a[a.index(marker):].strip(),b[b.index(marker):].strip())

class InstallTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.root=Path(self.temp.name)
        self.item=legacy.catalog()[0];self.key=(self.item["id"],self.item["version"])
        self.final=native._install_location(self.item,self.root)
        self.engine=inst.InstallationEngine(self.root)
        self.args=inputs(self.root,self.item)
    def plan(self,args=None):
        return self.engine.prepare(**(args or self.args))
    def approved(self,args=None):
        args=args or self.args
        plan=self.plan(args)
        return {**args,"plan_raw":plan,"confirmation":inst.approval_phrase(plan)}
    def run_install(self,args=None,**kw):
        req=self.approved(args);req.update(kw)
        with patch.object(native,"_fetch_pinned",side_effect=make_fake_source),\
             patch.object(native,"_run",side_effect=make_fake_build),\
             patch.object(legacy,"install",side_effect=AssertionError("old installer invoked")):
            return self.engine.apply(**req)
    def test_prepare_read_only_and_deterministic(self):
        with patch.object(native,"_fetch_pinned",side_effect=AssertionError("fetch")),\
             patch.object(native,"_run",side_effect=AssertionError("process")):
            p=self.plan()
            self.assertEqual(p,self.plan())
        self.assertEqual(list(self.root.iterdir()),[])
        self.assertFalse(parse(p)["grants_authority"])
    def test_source_only_compatible_with_original_status(self):
        r=self.run_install()
        self.assertEqual(r["local_installation_state"],"source_only")
        self.assertEqual(r,self.engine.receipt(*self.key))
        self.assertEqual(legacy.status_of(self.key[0],version=self.key[1],prefix=self.root)["status"],"source_only")
        self.assertIsNone(r["binary_sha256"])
        self.assertFalse((self.final/"bin").exists())
        self.assertFalse((self.final/"source/.git").exists())
        self.assertFalse(r["grants_authority"])
    def test_build_legacy_metadata_and_digest_parity(self):
        with patch.object(native,"_host",return_value="linux-x86_64"):
            args=inputs(self.root,self.item,"build")
            r=self.run_install(args)
        old=legacy.status_of(self.key[0],version=self.key[1],prefix=self.root)
        self.assertEqual(old["status"],"ready")
        self.assertEqual(old["binary_sha256"],r["binary_sha256"])
        self.assertEqual(r,self.engine.receipt(*self.key))
        self.assertEqual(self.engine.status(*self.key)["state"],"ready")
        self.assertFalse((self.final/"source/target").exists())
        self.assertFalse(r["runtime_evaluated"])
    def test_reads_existing_legacy_install_without_reclassifying(self):
        with patch.object(legacy,"_fetch_pinned",side_effect=make_fake_source),\
             patch.object(legacy,"_run",side_effect=AssertionError("build")):
            legacy.install(self.key[0],version=self.key[1],prefix=self.root)
        self.assertEqual(self.engine.status(*self.key)["state"],"source_only")
        with self.assertRaises(inst.InstallError):self.engine.receipt(*self.key)
        with self.assertRaisesRegex(inst.InstallError,"INSTALL_DESTINATION_EXISTS"):self.plan()
    def test_no_confirmation_or_changed_plan_no_fetch(self):
        approved=self.approved()
        with patch.object(native,"_fetch_pinned",side_effect=AssertionError("fetch")):
            with self.assertRaisesRegex(inst.InstallError,"INSTALL_CONFIRMATION_REQUIRED"):
                self.engine.apply(**{**approved,"confirmation":"INSTALL"})
            with self.assertRaisesRegex(inst.InstallError,"INSTALL_PLAN_CHANGED"):
                self.engine.apply(**{**approved,"plan_raw":approved["plan_raw"]+b" "})
        self.assertEqual(list(self.root.iterdir()),[])
    def test_changed_policy_bytes_and_descriptor_pin(self):
        approved=self.approved()
        with self.assertRaisesRegex(inst.InstallError,"INSTALL_PLAN_CHANGED"):
            self.engine.apply(**{**approved,"policy_raw":approved["policy_raw"]+b" "})
        item=deepcopy(self.item);item["summary"]+=" changed"
        with patch.object(legacy,"entry",return_value=item),\
             self.assertRaisesRegex(inst.InstallError,"INSTALL_DESCRIPTOR_MISMATCH"):self.plan()
    def test_policy_denies_release_and_build_scripts(self):
        p=parse(self.args["policy_raw"]);p["allowed_releases"]=[]
        with self.assertRaisesRegex(inst.InstallError,"INSTALL_POLICY_DENIED"):
            self.plan({**self.args,"policy_raw":encode_proposal(p)})
        args=inputs(self.root,self.item,"build")
        p=parse(args["policy_raw"]);p["allow_build_scripts"]=False
        with self.assertRaisesRegex(inst.InstallError,"BUILD_SCRIPT_APPROVAL_REQUIRED"):
            self.plan({**args,"policy_raw":encode_proposal(p)})
    def test_unknown_build_host_rejected_before_download(self):
        args=inputs(self.root,self.item,"build")
        with patch.object(native,"_host",return_value="linux-other"),\
             patch.object(native,"_fetch_pinned",side_effect=AssertionError("fetch")),\
             self.assertRaisesRegex(inst.InstallError,"INSTALL_HOST_UNSUPPORTED"):self.plan(args)
    def test_preview_lock_cannot_enter_legacy_path(self):
        p=self.approved()
        bad=encode_proposal({"schema_version":"openrgd.deployment-lock.v0.1-candidate","grants_authority":False})
        with self.assertRaisesRegex(inst.InstallError,"INSTALL_INPUT_SHAPE"):
            self.engine.prepare(policy_raw=p["policy_raw"],request_raw=bad)
        with self.assertRaisesRegex(inst.InstallError,"INSTALL_PLAN_CHANGED"):
            self.engine.apply(**{**p,"plan_raw":bad})
    def test_wrong_prefix_or_symlink_ancestor(self):
        other=self.root/"other";other.mkdir()
        with self.assertRaisesRegex(inst.InstallError,"INSTALL_POLICY_PREFIX_MISMATCH"):
            inst.InstallationEngine(other).prepare(**self.args)
        target=self.root/"elsewhere";target.mkdir()
        (self.root/"modules").symlink_to(target,target_is_directory=True)
        with self.assertRaisesRegex(inst.InstallError,"PRIVATE_INSTALL_DIRECTORY_REQUIRED"):self.plan()
        self.assertEqual(list(target.iterdir()),[])
    def test_manifest_failure_rolls_back_stage(self):
        def bad(item,dest):
            make_fake_source(item,dest)
            manifest=dest/"module.openrgd.json"
            value=json.loads(manifest.read_text());value["automatic_motion_on_load"]=True
            manifest.write_text(json.dumps(value))
        req=self.approved()
        with patch.object(native,"_fetch_pinned",side_effect=bad),\
             self.assertRaisesRegex(inst.InstallError,"LEGACY_STAGE_REJECTED"):
            self.engine.apply(**req)
        self.assertFalse(self.final.exists())
        self.assertEqual(list(self.final.parent.glob(inst.STAGE_PREFIX+"*")),[])
    def test_build_failure_or_mutated_source_never_commits(self):
        args=inputs(self.root,self.item,"build")
        with patch.object(native,"_host",return_value="linux-x86_64"):
            for mutate in (False,True):
                def build(argv,*,cwd):
                    if not mutate:raise native.RegistryError("fixture build failure")
                    result=make_fake_build(argv,cwd=cwd)
                    (cwd/"src/marker.txt").write_text("mutated by build")
                    return result
                req=self.approved(args)
                with patch.object(native,"_fetch_pinned",side_effect=make_fake_source),\
                     patch.object(native,"_run",side_effect=build),\
                     self.assertRaisesRegex(inst.InstallError,"BUILD_MUTATED_SOURCE" if mutate else "LEGACY_STAGE_REJECTED"):
                    self.engine.apply(**req)
                self.assertFalse(self.final.exists())
    def test_source_symlink_rejected_before_build(self):
        def fetch(item,dest):
            make_fake_source(item,dest)
            (dest/"link").symlink_to(self.root)
        with patch.object(native,"_fetch_pinned",side_effect=fetch),\
             self.assertRaisesRegex(inst.InstallError,"LEGACY_STAGE_REJECTED"):
            self.engine.apply(**self.approved())
        self.assertFalse(self.final.exists())
    def test_receipt_and_binary_tamper_detection(self):
        self.run_install()
        p=self.final/"manager-receipt.json"
        value=parse(p.read_bytes());value["grants_authority"]=True;p.write_bytes(encode_proposal(value))
        with self.assertRaises(inst.InstallError):self.engine.receipt(*self.key)
        self.assertEqual(self.engine.status(*self.key)["state"],"source_only")
        (self.final/"source/src/marker.txt").write_text("tampered")
        self.assertEqual(self.engine.status(*self.key)["state"],"tampered")
    def test_no_overwrite_or_implicit_upgrade(self):
        self.run_install()
        before=(self.final/"manager-receipt.json").read_bytes()
        with self.assertRaisesRegex(inst.InstallError,"INSTALL_DESTINATION_EXISTS"):self.plan()
        self.assertEqual(before,(self.final/"manager-receipt.json").read_bytes())
    def test_noreplace_refuses_external_empty_directory(self):
        req=self.approved();real=inst.publish_noreplace
        def competing(stage,final):
            final.mkdir()
            real(stage,final)
        with patch.object(native,"_fetch_pinned",side_effect=make_fake_source),\
             patch.object(inst,"publish_noreplace",side_effect=competing),\
             self.assertRaisesRegex(inst.InstallError,"INSTALL_DESTINATION_EXISTS"):
            self.engine.apply(**req)
        self.assertEqual(list(self.final.iterdir()),[])
    def child(self,body):
        script="import os,sys\nfrom pathlib import Path\nfrom unittest.mock import patch\nfrom rgd_module_manager import installation as i,native_legacy as n\nfrom rgd_registry import core as legacy\nfrom test_registry import make_fake_source\nfrom proposal import encode_proposal,digest\nfrom test_installation import inputs\nroot=Path(sys.argv[1]);item=legacy.catalog()[0];eng=i.InstallationEngine(root)\na=inputs(root,item);p=eng.prepare(**a);kw={**a,'plan_raw':p,'confirmation':i.approval_phrase(p)}\n"+body
        return subprocess.run([sys.executable,"-c",script,str(self.root)],capture_output=True,text=True,timeout=30)
    def test_competing_process_lock_denied(self):
        body="try:\n    eng.apply(**kw)\nexcept i.InstallError as e:\n    print(str(e));sys.exit(11)\nsys.exit(99)\n"
        with inst.writer_lock(self.root):
            r=self.child(body)
        self.assertEqual(r.returncode,11,r.stderr)
        self.assertIn("INSTALL_BUSY",r.stdout)
        self.assertFalse(self.final.exists())
    def test_process_exit_before_commit_retains_stage_and_blocks_retry(self):
        body="with patch.object(n,'_fetch_pinned',side_effect=make_fake_source),patch.object(i,'publish_noreplace',side_effect=lambda *a:os._exit(73)):\n    eng.apply(**kw)\n"
        r=self.child(body);self.assertEqual(r.returncode,73,r.stderr)
        self.assertFalse(self.final.exists())
        self.assertEqual(len(list(self.final.parent.glob(inst.STAGE_PREFIX+"*"))),1)
        with patch.object(native,"_fetch_pinned",side_effect=AssertionError("fetch")),\
             self.assertRaisesRegex(inst.InstallError,"INSTALL_RECOVERY_REQUIRED"):
            self.engine.apply(**self.approved())
    def test_process_exit_after_commit_lost_ack_receipt_available(self):
        body="real=i.fsync_dir\ndef after(path):\n    real(path)\n    if (path/item['version']/'manager-receipt.json').is_file():os._exit(74)\nwith patch.object(n,'_fetch_pinned',side_effect=make_fake_source),patch.object(i,'fsync_dir',side_effect=after):\n    eng.apply(**kw)\n"
        r=self.child(body);self.assertEqual(r.returncode,74,r.stderr)
        receipt=self.engine.receipt(*self.key)
        self.assertTrue(receipt["local_installation_committed"])
        self.assertEqual(legacy.status_of(self.key[0],version=self.key[1],prefix=self.root)["status"],"source_only")
        with self.assertRaisesRegex(inst.InstallError,"INSTALL_DESTINATION_EXISTS"):self.plan()

if __name__=="__main__":unittest.main(verbosity=2)
