"""Fresh owner process for D.4G. Only Manager and the pinned consumer contracts on PYTHONPATH."""
import fcntl
import os
from pathlib import Path
import sys
import termios

from proposal import digest
from rgd_module_manager import installation as inst
from rgd_module_manager.jobs import JobJournal
from rgd_module_manager.wheel_review import LocalApproval
from rgd_module_manager.wheel_stage import WheelSource


def main():
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    folder, exe = map(Path, sys.argv[1:3])
    jid, expected, boundary = sys.argv[3:6]
    app = sys.argv[6:] == ["application"]
    source = WheelSource(folder / "config.json", folder / "request.json", folder / "lock.json",
                         folder / ("install-policy.json" if app else "owner.json"), exe,
                         folder / "owner.json" if app else None)
    engine = inst.InstallationEngine.for_wheels(folder / "prefix", source)
    journal = JobJournal(engine)
    inputs = source.inputs()
    plan = engine.prepare(**inputs)
    if digest(plan) != expected:
        raise ValueError("INDEPENDENT_PLAN_MISMATCH")
    try:
        approval = LocalApproval(engine, jid, plan_raw=plan, **inputs)
    except inst.InstallError as exc:
        if boundary == "deny" and str(exc) == "WHEEL_APPROVAL_REQUIRED":
            return 70
        raise
    if boundary == "deny":
        raise ValueError("WRONG_CHALLENGE_ACCEPTED")
    args = dict(**inputs, confirmation=inst.approval_phrase(plan), authorize=approval)
    journal.submit(job_id=jid, plan_raw=plan, **args)
    publish = inst.publish_noreplace

    def stop(stage, final):
        if any(name in sys.modules for name in ("rgd_registry", "tools.cli_publication", "rgd_cognition", "rgd_profile", "openrgd")):
            raise ValueError("OWNER_IMPORT")
        if boundary == "stage":
            os._exit(71)
        publish(stage, final)
        if boundary == "rename":
            os._exit(72)

    inst.publish_noreplace = stop
    result = journal.run(jid, on_running=lambda: os._exit(73) if boundary == "running" else None, **args)
    if result["state"] != "SUCCEEDED":
        raise ValueError("INSTALLATION_FAILED")
    journal.verify_installation(jid)
    return 0


if __name__ == "__main__":
    sys.exit(main())
