"""Frozen offline comparisons for MOD-DIST-01D.4. Test inputs only."""
import hashlib
from io import BytesIO
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import sysconfig
import tempfile
from urllib.parse import unquote, urlsplit
import zipfile

from packaging.requirements import Requirement
from packaging.tags import parse_tag, sys_tags
from packaging.utils import canonicalize_name, parse_wheel_filename

HERE = Path(__file__).resolve().parent
CORE, WORK = map(Path, sys.argv[1:3])
CONTRACTS = CORE / "contracts"
sys.path.insert(0, str(HERE.parents[1] / "src"))
for family in ("module-publication", "publication-trust", "build-provenance", "release-admission",
               "release-ledger", "module-planning", "manager-service"):
    sys.path.append(str(CONTRACTS / family / "v0.1.0"))
import wheel_inspection as wheel
from rgd_module_manager import runtime_lock as manager
from rgd_module_manager.artifact_evidence import Rejected

DATA = json.loads((HERE / "measurements.json").read_bytes())
TARGET = set(sys_tags())
LAB = sys.version_info[:2] == (3, 10)


def check(ok, label):
    if not ok:
        raise ValueError(label)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def measurement(raw):
    return {"bytes": len(raw), "sha256": sha(raw)}


def prepare():
    # Version pins belong to Cognition. These hashes freeze the review sample only.
    check(sha((WORK / "cog25/requirements-ci.txt").read_bytes()) == DATA["source_sha256"]["cog_ci"],
          "source CI pins")
    check(sha((WORK / "periph.txt").read_bytes()) ==
          DATA["source_sha256"]["periph310" if LAB else "periph312"], "PERIPH source pins")
    observations = {}
    for filename, row in DATA["cognition_observed"].items():
        name, version, _, tags = parse_wheel_filename(filename)
        if TARGET & tags:
            check(name not in observations, "ambiguous test sample")
            observations[name] = (version, row["sha256"])
    lines = []
    for line in (WORK / "cog25/requirements-ci.txt").read_text().splitlines():
        if not line or line.startswith("#"):
            continue
        r = Requirement(line)
        if r.name in ("setuptools", "wheel") or (r.marker and not r.marker.evaluate()):
            continue
        name = canonicalize_name(r.name)
        version, digest = observations.pop(name)
        check(str(r.specifier) == f"=={version}" and not r.url and not r.extras, "CI input drift")
        lines.append(f"{name}=={version} --hash=sha256:{digest}\n")
    check(len(lines) == 6 and not observations, "Cognition sample")
    (WORK / "cog.txt").write_text("".join(lines))


def refused(path, raw, expected):
    try:
        manager._package(path.name, raw, {}, set())
    except Rejected as exc:
        check(str(exc) == expected, str(exc))
    else:
        raise ValueError("Manager profile unexpectedly changed")


def native_files(path, raw):
    # Only the four externally pinned test wheels reach this comparison.
    # Preserve the Core archive refusal and inspect in memory without extraction.
    try:
        wheel.read_archive(raw)
    except wheel.InspectionError as exc:
        code = str(exc)
    else:
        raise ValueError("native bytes passed the pure reader")
    pin = DATA["extensions"][path.name]
    check(code == ("WHEEL_ENTRY_LIMIT" if pin["bytes"] > wheel.MAX_FILE else
                   "UNSUPPORTED_WHEEL_CONTENT"), code)
    with zipfile.ZipFile(BytesIO(raw)) as archive:
        entries = archive.infolist()
        check(len(entries) <= 10 and sum(e.file_size for e in entries) <= 2**21, "sample bounds")
        files = {e.filename: archive.read(e) for e in entries}
        check(len(files) == len(entries), "duplicate member")
    member, = [name for name in files if name.endswith(".so")]
    binary = files[member]
    check(pin == {"member": member, **measurement(binary)} and
          member == "rpds/rpds" + sysconfig.get_config_var("EXT_SUFFIX"), "native member")
    with tempfile.NamedTemporaryFile() as temp:
        temp.write(binary)
        temp.flush()
        out = subprocess.check_output(["readelf", "-W", "-h", "-d", "-V", temp.name],
                                      env=dict(os.environ, LC_ALL="C"), text=True, timeout=10)
    check(binary[:6] == b"\x7fELF\x02\x01" and binary[16:20] == b"\x03\x00\x3e\x00", "ELF identity")
    check(not re.search(r"\((?:RPATH|RUNPATH|TEXTREL)\)", out), "unexpected dynamic flag")
    needed = set(re.findall(r"\(NEEDED\).*?\[([^\]]+)\]", out))
    expected = {"libgcc_s.so.1", "libpthread.so.0", "libc.so.6", "ld-linux-x86-64.so.2"}
    if path.name.startswith("rpds_py-0.27.1-"):
        expected.update(("libdl.so.2", "librt.so.1"))
    check(needed == expected, "DT_NEEDED drift")
    versions = re.findall(r"Name: GLIBC_([0-9.]+)", out)
    check(max(tuple(map(int, v.split("."))) for v in versions) == (2, 14), "symbol drift")
    print("STATIC_ONLY", path.name, code, sorted(needed))
    return files


def inspect(path, raw, owner=None):
    key, version, build, tags = parse_wheel_filename(path.name)
    check(not build and TARGET & tags, "tag mismatch")
    native = key == "rpds-py"
    files = native_files(path, raw) if native else wheel.read_archive(raw)
    dist = path.name.rsplit("-", 3)[0] + ".dist-info/"
    wheel.check_record(files, dist + "RECORD")
    meta = wheel.read_headers(files[dist + "METADATA"])
    check(canonicalize_name(wheel.field(meta, "Name")) == key
          and wheel.field(meta, "Version") == str(version), "metadata identity")
    info = wheel.read_headers(files[dist + "WHEEL"])
    declared = set().union(*(parse_tag(str(t)) for t in info.get_all("Tag", [])))
    check(tags == declared and wheel.field(info, "Root-Is-Purelib").lower() ==
          ("false" if native else "true"), "wheel tag set")
    if owner:
        check(meta.get_all("Dynamic") == ["license-file"] and wheel.field(meta, "License-File") == "LICENSE"
              and files[dist + "licenses/LICENSE"] == (WORK / owner / "LICENSE").read_bytes(), "license binding")
        refused(path, raw, "PACKAGE_METADATA_UNSUPPORTED")
    elif native or key in ("six", "rfc3339-validator"):
        refused(path, raw, "PACKAGE_TAG")


def inputs(owner):
    path, = (WORK / (owner + "-wheel")).glob("*.whl")
    raw = path.read_bytes()
    check(measurement(raw) == DATA["roots"][owner], "root bytes " + owner)
    inspect(path, raw, owner)
    return path


def dependencies(owner):
    lock = (WORK / (owner + ".txt")).read_bytes()
    expected = DATA["source_sha256"]["periph310" if LAB else "periph312"] if owner == "periph" else sha(lock)
    rows = manager.pins(lock, "sha256:" + expected)
    folder = WORK / (owner + "-deps")
    paths = sorted(folder.iterdir())
    check(len(paths) == (8 if owner == "periph" else 6), "inventory")
    different = {key for key, (_, _, filename) in rows.items() if not (folder / filename).is_file()}
    check(different == ({"rpds-py", "six", "rfc3339-validator"} if owner == "periph"
                        else {"rpds-py"}), "Manager inventory boundary")
    for path in paths:
        name, version, _, _ = parse_wheel_filename(path.name)
        raw = path.read_bytes()
        v, digest, _ = rows.pop(name)
        check(v == str(version) and digest == "sha256:" + sha(raw), "dependency pin")
        if owner == "cog":
            check(measurement(raw) == DATA["cognition_observed"][path.name], "Cognition bytes")
        inspect(path, raw)
    check(not rows, "missing dependency")
    return paths


def resolve(roots, deps, denial=None):
    """Use pip solely as an independent, offline metadata comparator."""
    args = [sys.executable, "-IB", "-m", "pip", "--isolated", "--disable-pip-version-check",
            "--no-cache-dir", "install", "--dry-run", "--ignore-installed", "--no-index",
            "--only-binary=:all:", "--report", "-", "-q"]
    for folder in sorted({p.parent for p in deps}):
        args.extend(["--find-links", str(folder)])
    result = subprocess.run([*args, *roots], capture_output=True, timeout=60, text=True)
    if denial:
        check(result.returncode == 1 and denial in result.stderr, result.stderr)
        print("REFUSED", denial)
        return
    check(result.returncode == 0, result.stderr)
    report = json.loads(result.stdout)["install"]
    observed = {}
    for entry in report:
        source = entry["download_info"]
        url = urlsplit(source["url"])
        check(url.scheme == "file" and not url.netloc, "nonlocal result")
        archive = source["archive_info"]
        observed[Path(unquote(url.path))] = (archive.get("hashes", {}).get("sha256")
                                             or archive["hash"].removeprefix("sha256="))
    check(len(report) == len(observed) and observed == {
        p: sha(p.read_bytes()) for p in roots + deps}, "resolver selection")
    print("OFFLINE_SELECTION", roots[0].parent.name, len(deps))


def isolated(owner, other):
    # Empty interpreters. Deliberately point PYTHONPATH at the other owner's
    # actual jsonschema wheel. Isolated mode must ignore it on both starts.
    env = WORK / (owner + "-empty")
    subprocess.run([sys.executable, "-IB", "-m", "venv", "--without-pip", env], check=True, timeout=30)
    script = """
import importlib.metadata as md
from pathlib import Path
import site, sys, sysconfig
root = Path(sys.argv[1])
probe, = md.distributions(path=[sys.argv[2]])
if probe.metadata["Name"].lower() != "jsonschema":
    raise SystemExit("missing comparison wheel")
if not (sys.flags.isolated and Path(sys.prefix) == root and sys.base_prefix != sys.prefix
        and not site.ENABLE_USER_SITE and Path(sysconfig.get_path("purelib")).is_relative_to(root)
        and not list(md.distributions()) and sys.argv[2] not in sys.path):
    raise SystemExit("ambient package exposure")
"""
    probe, = [p for p in other if p.name.startswith("jsonschema-")]
    for _ in range(2):
        subprocess.run([env / "bin/python", "-IB", "-c", script, env, probe],
                       env=dict(os.environ, PYTHONPATH=str(probe)), check=True, timeout=15)


def review():
    matching = {name for name in DATA["extensions"] if parse_wheel_filename(name)[3] & TARGET}
    actual = {p.name for p in WORK.glob("*-deps/rpds_py-*.whl")}
    check(len(actual) == 2 and actual == matching, "interpreter substitution")
    periph, a, b = map(inputs, ("periph", "cog25", "cog41"))
    check(a.name == b.name and sha(a.read_bytes()) != sha(b.read_bytes()), "same-name control")
    p, c = map(dependencies, ("periph", "cog"))
    isolated("periph", c)
    isolated("cog", p)
    for root in (a, b):
        resolve([root], c)
    resolve([periph], p, "requires a different Python" if LAB else None)
    if not LAB:
        resolve([periph, a], p + c, "ResolutionImpossible")
    print("NATIVE_REVIEW_PASS", sys.version.split()[0], "INSTALL_HOLD ACTIVATION_HOLD")


if __name__ == "__main__":
    {"prepare": prepare, "review": review}[sys.argv[3]]()
