"""Hosted CI rehearsal. Three distinct unprivileged filesystems on private loopback."""
from contextlib import ExitStack
import os
from pathlib import Path
import select
import subprocess
import sys
import tempfile
from uuid import uuid4

from operation_lab import Peer, draft, reference, write
from proposal import encode_proposal, parse
from rgd_module_manager.operation_contract import require


UID = {"manager": 24001, "console": 24002, "operator": 24003}
IMAGE = "python@sha256:d348349087e79cfc52b4a3eda389c62ff9cee8f71f01cafb9e0f4e3e7eb70c14"


def participant(role, path):
    require(os.geteuid() == UID[role] and not Path("/var/run/docker.sock").exists(), "UID")
    visible = {p.name for p in path.iterdir()}
    require(visible == ({"manager", "state"} if role == "manager" else {role}), "CUSTODY")
    if role == "manager":
        from fixture import Fixture, terminal_pins
        selected = input()
        with Fixture(path).session() as f:
            print(encode_proposal([f.console.port, f.owner.instance]).decode(), end="", flush=True)
            require(input() == "prepared", "ORDER")
            pins = terminal_pins(f, selected)
            print(encode_proposal(pins).decode(), end="", flush=True)
            require(input() == "queued", "ORDER")
            require(f.journal.get(selected)["state"] == "QUEUED" and len(f.journal.list()) == 1
                    and not (f.journal.root / "modules").exists(), "NO_RUN")
        return
    require(not Path("/registry").exists(), "CATALOG_EXPOSURE")
    item = parse(sys.stdin.buffer.readline())
    if role == "console":
        peer = Peer(path, *item["channel"])
        if "ref" not in item:
            ref = reference(peer.prepare(draft(), item["job_id"]))
            require(peer.send("install.approve", dict(**ref, confirm_build_scripts=False))["error"] == "DENIED",
                    "ROLE_CONFUSION")
            require(peer.send("jobs.submit", ref)["error"] == "APPROVAL_REQUIRED", "EARLY_SUBMIT")
            print(encode_proposal(ref).decode(), end="")
        else:
            require(peer.invoke("jobs.submit", item["ref"])["state"] == "QUEUED", "SUBMIT")
        return
    from terminal import decide
    write(path / role / "owner.json", item["pins"])
    answer = "CONFIRM " + item["pins"]["expected_review"]
    require(decide(path / role, encode_proposal(item["ref"]), lambda _: answer) == "OWNER_APPROVED",
            "OPERATOR")
    peer = Peer(path, item["pins"]["port"], item["pins"]["instance"], role)
    require(peer.send("jobs.submit", item["ref"])["error"] == "DENIED", "OPERATOR_SUBMIT")


def check(upstream):
    from fixture import Fixture
    root = Path(__file__).resolve().parents[2]
    selected = uuid4().hex
    f = Fixture()
    with f.temp, tempfile.TemporaryDirectory() as temp, ExitStack() as stack:
        require(f.path.parent == Path("/tmp"), "TMPFS")
        deps = Path(temp) / "deps"
        subprocess.run([sys.executable, "-m", "pip", "install", "--no-deps", "--only-binary=:all:",
                        "--require-hashes", "--target", str(deps), "-r",
                        str(upstream / "periph/requirements-host.lock.txt")], check=True)
        deps.chmod(0o755)
        shared = {"/deps": deps, "/src": root / "src", "/lab": root / "labs/admission",
                  "/tests": root / "tests", "/core/contracts": upstream / "core_current/contracts"}
        history = "docs/history/extension-architecture/somatic-alignment-review/contracts"
        shared["/core/" + history] = upstream / "core_current" / history
        paths = ["/deps", "/src", "/lab", "/tests", "/registry", "/periph",
                 "/core/contracts/identity/principal-binding/v0.1.0"]
        for name in ("module-publication", "release-ledger", "release-admission", "module-planning", "manager-service"):
            paths.append("/core/contracts/" + name + "/v0.1.0")
        ids = {}
        for role, uid in UID.items():
            mounts = shared.copy()
            if role == "manager":
                for directory in ("registry", "rgd_registry"):
                    mounts["/registry/" + directory] = upstream / "registry_legacy" / directory
                mounts["/periph/authorization_candidate"] = upstream / "periph/authorization_candidate"
                mounts["/periph/contracts"] = upstream / "periph/contracts"
            net = "none" if role == "manager" else "container:" + ids["manager"]
            cmd = ["docker", "run", "-d", "--init", "--read-only", "--cap-drop", "ALL",
                   "--security-opt", "no-new-privileges", "--user", f"{uid}:{uid}", "--network", net,
                   "--tmpfs", "/tmp:rw,noexec,nosuid,nodev,size=16m,mode=1777", "-e", "PYTHONPATH=" + os.pathsep.join(paths)]
            for dest, src in mounts.items():
                cmd += ["--mount", f"type=bind,src={src},dst={dest},readonly"]
            container = subprocess.check_output(cmd + [IMAGE, "sleep", "180"], text=True).strip()
            ids[role] = container
            stack.callback(subprocess.run, ["docker", "rm", "-f", container], stdout=subprocess.DEVNULL)
            # Check role dependencies before passing any disposable material.
            imports = "import operation_lab, terminal" + (", fixture, rgd_registry.core" if role == "manager" else "")
            subprocess.run(["docker", "exec", container, "python", "-B", "-c", imports], check=True)
            folders = [role, "state"] if role == "manager" else [role]
            payload = subprocess.check_output(["tar", "-C", str(f.path), "-cf", "-", *folders])
            subprocess.run(["docker", "exec", container, "mkdir", "-m", "700", str(f.path)], check=True)
            subprocess.run(["docker", "exec", "-i", container, "tar", "-C", str(f.path), "-xf", "-"],
                           input=payload, check=True)

        def command(role):
            return ["docker", "exec", "-i", ids[role], "python", "-B", "/lab/roles.py",
                    role, str(f.path)]

        def send(role, data):
            return subprocess.check_output(command(role), input=encode_proposal(data), timeout=30)

        with subprocess.Popen(command("manager"), stdin=subprocess.PIPE, stdout=subprocess.PIPE) as owner:
            def read():
                require(select.select([owner.stdout], [], [], 30)[0], "OWNER_TIMEOUT")
                message = owner.stdout.readline()
                require(message, "OWNER_DISCONNECTED")
                return parse(message)

            try:
                owner.stdin.write(selected.encode() + b"\n")
                owner.stdin.flush()
                channel = read()
                ref = parse(send("console", dict(channel=channel, job_id=selected)))
                owner.stdin.write(b"prepared\n")
                owner.stdin.flush()
                pins = read()
                send("operator", dict(pins=pins, ref=ref))
                send("console", dict(channel=channel, ref=ref))
                owner.stdin.write(b"queued\n")
                owner.stdin.flush()
                require(owner.wait(timeout=15) == 0, "CUSTODY_CHECK")
            finally:
                if owner.poll() is None:
                    owner.kill()
    print("PRINCIPAL_CUSTODY_PASS manager=24001 console=24002 operator=24003 queued_only")


if __name__ == "__main__":
    if len(sys.argv) == 2:
        check(Path(sys.argv[1]).resolve())
    else:
        participant(sys.argv[1], Path(sys.argv[2]))
