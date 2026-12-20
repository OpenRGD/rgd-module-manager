"""CI-only explicit real pinned Calibration Git/Cargo smoke in isolated roots."""
from pathlib import Path
import json
import tempfile
import subprocess
import sys

from rgd_registry import core as legacy
from rgd_module_manager.installation import InstallationEngine,approval_phrase
from test_installation import inputs
from proposal import digest

def need(ok,code):
    if not ok:raise RuntimeError(code)

item=legacy.entry("org.openrgd.calibration","0.2.0")
need(item["source"]["commit_sha"]=="81700401e2fa6d370a86b6c1f5a48802bc5f1fc7","CAL_PIN")
for mode in ("source_only","build"):
    with tempfile.TemporaryDirectory(prefix="rgd-manager-real-install-") as d:
        root=Path(d);engine=InstallationEngine(root)
        args=inputs(root,item,mode);plan=engine.prepare(**args)
        receipt=engine.apply(**args,plan_raw=plan,confirmation=approval_phrase(plan))
        need(engine.receipt(item["id"],item["version"])==receipt,"RECEIPT")
        status=legacy.status_of(item["id"],version=item["version"],prefix=root)
        need(status["status"]==("ready" if mode=="build" else "source_only"),"LEGACY_STATUS")
        if mode=="build":
            # Same owner-approved passive regression as original Registry CI.
            bundle=legacy.REGISTRY_ROOT.parent/"tests/fixtures/rgd-synthetic"
            result=subprocess.run([status["binary"],"inspect","--bundle",str(bundle)],
                capture_output=True,timeout=35,check=True)
            report=json.loads(result.stdout)
            need(report["model_id"]=="registry_ci_synthetic_robot","CAL_MODEL")
            need(report["coverage"]["candidate_fields"]==2,"CAL_COVERAGE")
            need(report["current_robot_position_observed"] is False and report["export_preview"] is None,"CAL_PASSIVE")
            need(receipt["binary_sha256"]==status["binary_sha256"],"BINARY_DIGEST")
        print("REAL_LEGACY_INSTALL_PASS",json.dumps({"mode":mode,"source_commit":receipt["source_commit"],
              "state":receipt["local_installation_state"],"binary_sha256":receipt["binary_sha256"]},sort_keys=True))
