"""InstallationEngine's offline profile for the closed Core wheel layout."""
from contextlib import contextmanager
from dataclasses import dataclass
import os
from pathlib import Path
import stat
import subprocess
from typing import Callable

from proposal import MAX_METADATA, MAX_TOTAL, digest, encode_proposal as encode, parse

from . import catalog_store as store, installation as inst, wheel_review as review
from .installation import require

# The reviewed Core profile has no .data spreading or script rewriting.
# Bound the entire expanded release as well as each Core-checked archive.
MAX_FILES = 2048
MAX_EXPANDED = 4 * MAX_TOTAL
LINK = "env/bin/python"
CONFIG = "env/pyvenv.cfg"
PLAN = "manager-plan.json"
RECEIPT = "manager-receipt.json"


@dataclass(frozen=True)
class WheelSource:
    """Manager provisioned physical inputs. Never read a path supplied by a wheel."""
    config: Path
    request: Path
    lock: Path
    policy: Path
    interpreter: Path
    application_selection: Path | None = None

    def inputs(self):
        from .acquisition import _input
        return dict(policy_raw=_input(self.policy), request_raw=_input(self.request))


@dataclass(frozen=True)
class _Bundle:
    plan: bytes
    files: dict
    interpreter: Path
    recheck: Callable


def _inventory(files):
    return digest(encode([[name, len(data), digest(data)] for name, data in sorted(files.items())]))


def _environment(exe, target):
    python = target["python"]
    site = f'env/lib/python{python.rsplit(".", 1)[0]}/site-packages'
    require(str(exe).isprintable() and str(exe.parent).strip() == str(exe.parent),
            "WHEEL_INTERPRETER_PATH")
    # Minimal PEP 405 environment. No staging paths, activation scripts, pip or bytecode.
    cfg = f"home = {exe.parent}\ninclude-system-site-packages = false\nversion = {python}\n"
    return {CONFIG: cfg.encode()}, site


def _payload(exe, report, row, materials):
    import native_wheel
    import wheel_inspection

    runtime = materials["runtime"]
    evidence = parse(runtime["evidence.json"])
    target = report["target"]

    def checked(entry):
        name = entry["filename"]
        raw = (materials if name == row["artifact"]["filename"] else runtime)[name]
        require(digest(raw) == entry["sha256"], "WHEEL_DIGEST")
        if entry["native"]:
            dist = name.split("-", 1)[0] + "-" + entry["version"] + ".dist-info"
            archive, _, _ = native_wheel.read_native(raw, dist, target["soabi"])
            return archive
        return wheel_inspection.read_archive(raw)

    entries = [evidence["root"], *evidence["dependencies"]]
    return _assemble(exe, target, entries, checked)


def _assemble(exe, target, entries, checked):
    """Apply one layout and aggregate bound to either verified archive profile."""
    files, site = _environment(exe, target)
    wheels = []
    total = len(files[CONFIG])
    for entry in entries:
        archive = checked(entry)
        for key, data in archive.items():
            dest = site + "/" + key
            total += len(data)
            require(dest not in files and len(files) < MAX_FILES and total <= MAX_EXPANDED,
                    "WHEEL_INVENTORY_LIMIT")
            files[dest] = data
        wheels.append({k: entry[k] for k in ("name", "version", "filename", "sha256", "size_bytes")})
    return files, wheels, site


@contextmanager
def verified(root, source, policy_raw, request_raw, *, installed=False):
    """Reuse the exact D.4F retained bytes under the same exclusive catalog session."""
    from . import acquisition, cli_eligibility as cli
    try:
        require(type(source) is WheelSource and store.private(root) == root, "WHEEL_SOURCE_REQUIRED")
        p = review.policy(policy_raw, request_raw)
        if installed:
            # Readback of existing evidence never renews authority to install.
            require(p["operator_uid"] == os.geteuid(), "WHEEL_OWNER_DENIED")
        else:
            review.active(p)
        inputs = dict(policy_raw=policy_raw, request_raw=request_raw)
        require(source.inputs() == inputs and p["prefix_sha256"] == inst.prefix_digest(root),
                "WHEEL_SCOPE_CHANGED")
        config = acquisition._input(source.config)
        if p["schema_version"] == review.APPLICATION_POLICY:
            from .application_installation import application_bundle
            with application_bundle(root, source, p, inputs, config, installed=installed) as bundle:
                yield bundle
            return
        require(source.application_selection is None and not installed, "WHEEL_PROFILE_CONFLICT")
        selection = cli.Selection(source.interpreter, p["interpreter_sha256"], p["host_id"],
                                  [(p["artifact_sha256"], p["owner_policy_sha256"])], p["extension_sha256"])
        with acquisition._verified(prefix=root, config=source.config, request=source.request, lock=source.lock,
                                   cli=selection, commit_guard=True) as (report, materials, guard):
            require(report["isolated_plan_eligible"] and report["publication_committed"]
                    and report["lock_sha256"] == p["lock_sha256"] and len(report["releases"]) == 1,
                    "WHEEL_SINGLE_RELEASE")
            row, = report["releases"]
            require(all(row[k] == p[k] for k in (*review.KEY, "artifact_sha256", "owner_policy_sha256",
                                                  "extension_sha256")), "WHEEL_RELEASE")
            files, wheels, site = _payload(source.interpreter, report, row, materials[p["artifact_sha256"][7:]])
            identity = dict(schema_version=inst.WHEEL_PLAN)
            if "runtime_profile" in row:
                identity.update(schema_version=inst.PROFILED_WHEEL_PLAN,
                                release_policy_sha256=row["release_policy_sha256"],
                                profile_sha256=row["runtime_profile"]["profile_sha256"])
            plan = encode(dict(**identity, **review.EFFECTS,
                               policy_sha256=digest(policy_raw), request_sha256=digest(request_raw),
                               not_before=p["not_before"], expires_at=p["expires_at"],
                               config_sha256=digest(config), assessment_sha256=digest(encode(report)),
                               interpreter_path_sha256=digest(os.fsencode(source.interpreter)),
                               target=report["target"], observed_libc=report["observed_libc"],
                               destination=review.destination(p), site=site, wheels=wheels,
                               inventory_sha256=_inventory(files), file_count=len(files),
                               **{k: p[k] for k in (*review.PINS, *review.KEY, "operator_uid", "host_id",
                                                     "extension_sha256")},
                               **{k: row[k] for k in ("entry_point", "environment_key_sha256",
                                    "publication_receipt_sha256", "producer_lock_sha256", "runtime_lock_sha256",
                                    "admission_sha256", "git_commit", "evidence_sha256")},
                               published_sha256=report["published_sha256"], timestamp_sha256=report["timestamp_sha256"]))
            require(len(plan) <= MAX_METADATA, "WHEEL_PLAN_LIMIT")

            def recheck():
                require(source.inputs() == inputs and acquisition._input(source.config) == config,
                        "WHEEL_SCOPE_CHANGED")
                inst.check_interpreter(source.interpreter, p["interpreter_sha256"])
                review.active(p)
                guard()

            yield _Bundle(plan, files, source.interpreter, recheck)
    except inst.InstallError:
        raise
    except Exception as exc:
        # External verification libraries use several rejection types. Never
        # retry a failed operation. The journal inspects the actual commit.
        raise inst.InstallError("WHEEL_VERIFICATION_FAILED") from exc


def _private_directory(path):
    inst.private_dir(path)
    require(stat.S_IMODE(path.lstat().st_mode) == 0o700, "WHEEL_DIRECTORY")


def _read(path, limit):
    st = path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid() and st.st_nlink == 1
            and stat.S_IMODE(st.st_mode) == 0o600 and st.st_size <= limit, "WHEEL_FILE")
    with path.open("rb") as stream:
        raw = stream.read(limit + 1)
    require(len(raw) == st.st_size, "WHEEL_FILE")
    return raw


def _inspect(folder, raw, *, measured=False):
    plan = parse(raw)
    _private_directory(folder)
    receipt = review.receipt(raw)
    require(_read(folder / PLAN, MAX_METADATA) == raw and _read(folder / RECEIPT, MAX_METADATA) == encode(receipt),
            "WHEEL_SIDECARS")
    files, dirs = {}, set()
    remaining = MAX_EXPANDED
    pending = [folder]
    while pending:
        parent = pending.pop()
        with os.scandir(parent) as entries:
            for entry in entries:
                path = Path(entry.path)
                name = path.relative_to(folder).as_posix()
                if name in (PLAN, RECEIPT, LINK):
                    continue
                if entry.is_dir(follow_symlinks=False):
                    _private_directory(path)
                    require(len(dirs) < MAX_FILES * 4, "WHEEL_DIRECTORY_LIMIT")
                    dirs.add(name)
                    pending.append(path)
                else:
                    require(len(files) < MAX_FILES, "WHEEL_FILE_LIMIT")
                    data = _read(path, remaining)
                    files[name] = data
                    remaining -= len(data)
    expected_dirs = {str(d) for name in (*files, LINK) for d in Path(name).parents if d != Path(".")}
    require(dirs == expected_dirs and len(files) == plan["file_count"]
            and _inventory(files) == plan["inventory_sha256"], "WHEEL_INVENTORY")
    link = folder / LINK
    require(stat.S_ISLNK(link.lstat().st_mode) and link.lstat().st_uid == os.geteuid()
            and link.lstat().st_nlink == 1, "WHEEL_BASE_LINK")
    target = os.readlink(link)
    require(digest(os.fsencode(target)) == plan["interpreter_path_sha256"]
            and Path(target).resolve(strict=True) == Path(target), "WHEEL_BASE_LINK")
    inst.check_interpreter(Path(target), plan["interpreter_sha256"])
    return (receipt, files) if measured else receipt


def inspect_install(root, raw, *, measured=False):
    """Historical verification reads files only. It never runs even the base interpreter."""
    p = parse(raw)
    require(p["schema_version"] in inst.WHEEL_PLANS and p["prefix_sha256"] == inst.prefix_digest(root)
            and all(isinstance(p[k], str) and p[k] not in ("", ".", "..") and "/" not in p[k]
                    for k in review.KEY), "WHEEL_SCOPE_CHANGED")
    parent = root / "modules" / p["module_id"]
    try:
        for directory in (parent.parent, parent):
            inst.private_dir(directory)
        return _inspect(parent / p["module_version"], raw, measured=measured)
    except (OSError, ValueError, RuntimeError) as exc:
        raise inst.InstallError("WHEEL_INSTALLATION_INVALID") from exc


def _write(path, data):
    with path.open("xb") as stream:
        os.fchmod(stream.fileno(), 0o600)
        stream.write(data)


def stage_wheels(stage, bundle):
    from .cli_eligibility import probe_empty
    plan = parse(bundle.plan)
    site = stage / plan["site"]
    for folder in (stage / "env", stage / "env/bin", site.parent.parent, site.parent, site):
        folder.mkdir(mode=0o700)
    (stage / LINK).symlink_to(bundle.interpreter)
    _write(stage / CONFIG, bundle.files[CONFIG])
    options = dict(check=True, timeout=20, cwd=stage, stdin=subprocess.DEVNULL, stderr=subprocess.PIPE,
                   env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": str(stage)})
    info = probe_empty(stage / "env", bundle.interpreter, options)
    require(info["python"] == plan["target"]["python"] and info["soabi"] == plan["target"]["soabi"]
            and info["libc"] == plan["observed_libc"], "WHEEL_STAGED_TARGET")
    # Never invoke the interpreter once the first payload file is present.
    for name, data in bundle.files.items():
        if name != CONFIG:
            path = stage / name
            for parent in reversed(path.relative_to(site).parents):
                directory = site / parent
                if not directory.exists():
                    directory.mkdir(mode=0o700)
            _write(path, data)
    _write(stage / PLAN, bundle.plan)
    _write(stage / RECEIPT, encode(review.receipt(bundle.plan)))
    inst.sync_stage(stage, interpreter=bundle.interpreter)
    _inspect(stage, bundle.plan)
