"""One bounded staging process. Only the parent owns publication and the journal."""
from pathlib import Path
import os
import resource
import signal
import subprocess
import sys
import tempfile
from urllib.parse import urlsplit

from proposal import digest, encode_proposal, parse
from . import installation as inst

WALL_SECONDS = 600


def _limit(kind, ceiling):
    _, hard = resource.getrlimit(kind)
    limit = ceiling if hard == resource.RLIM_INFINITY else min(ceiling, hard)
    resource.setrlimit(kind, (limit, limit))


def _stage(stage, plan_raw):
    os.umask(0o077)
    for kind, limit in ((resource.RLIMIT_CORE, 0), (resource.RLIMIT_CPU, 450),
                        (resource.RLIMIT_NOFILE, 256), (resource.RLIMIT_FSIZE, 512 << 20),
                        (resource.RLIMIT_AS, 6 << 30)):
        _limit(kind, limit)
    plan = parse(plan_raw)
    engine = inst.InstallationEngine(stage.parents[2])
    item = engine._descriptor(plan["module_id"], plan["module_version"])
    inst.private_dir(stage)
    inst.require(stage.name.startswith(inst.STAGE_PREFIX)
                 and stage.parent == inst.native._install_location(item, engine.root).parent
                 and plan["schema_version"] == inst.PLAN and plan["mode"] in inst.MODES
                 and plan["prefix_sha256"] == inst.prefix_digest(engine.root)
                 and plan["descriptor_sha256"] == digest(encode_proposal(item)), "WORKER_CONTEXT")
    # Identical implementation to the local path. No final rename or job mutation.
    engine._stage(item, stage, plan_raw, plan["mode"])


def stage_in_process(stage, plan_raw):
    import proposal
    import rgd_registry
    paths = [Path(__file__).resolve().parents[1], Path(proposal.__file__).resolve().parent,
             Path(rgd_registry.__file__).resolve().parent.parent]
    with tempfile.TemporaryDirectory(prefix="manager-worker-") as home:
        env = {"HOME": home, "PATH": os.environ["PATH"], "CARGO_BUILD_JOBS": "2",
               "GIT_TERMINAL_PROMPT": "0", "GIT_CONFIG_NOSYSTEM": "1",
               "PYTHONPATH": os.pathsep.join(map(str, paths)), "LANG": "C.UTF-8",
               "RUSTUP_HOME": os.environ.get("RUSTUP_HOME", str(Path.home() / ".rustup"))}
        for key in ("RUSTUP_TOOLCHAIN", "SSL_CERT_FILE", "GIT_SSL_CAINFO"):
            if key in os.environ:
                env[key] = os.environ[key]
        proxy = os.environ.get("HTTPS_PROXY")
        if proxy:
            parts = urlsplit(proxy)
            inst.require(parts.scheme in ("http", "https") and parts.hostname and parts.username is None
                         and not parts.query and not parts.fragment and parts.path in ("", "/"), "WORKER_PROXY")
            env["HTTPS_PROXY"] = proxy
        with subprocess.Popen([sys.executable, "-B", "-s", "-m", __name__, str(stage)],
                              stdin=subprocess.PIPE, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              cwd=home, env=env, start_new_session=True, close_fds=True) as child:
            try:
                child.communicate(plan_raw, timeout=WALL_SECONDS)
            except subprocess.TimeoutExpired as exc:
                try:
                    os.killpg(child.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                child.wait()
                raise inst.InstallError("STAGE_TIMEOUT") from exc
            inst.require(child.returncode == 0, "STAGE_WORKER_FAILED")
    inst.require((stage / "manager-plan.json").read_bytes() == plan_raw, "WORKER_PLAN_CHANGED")
    receipt = parse((stage / "manager-receipt.json").read_bytes())
    inst.require(receipt["plan_sha256"] == digest(plan_raw), "WORKER_RECEIPT_CHANGED")
    return receipt


if __name__ == "__main__":
    _stage(Path(sys.argv[1]), sys.stdin.buffer.read(65537))
