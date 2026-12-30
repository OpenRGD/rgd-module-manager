"""Check one isolated pure-Python runtime against owner-pinned local bytes."""
from __future__ import annotations

import re
import sys

from packaging.markers import default_environment
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.tags import sys_tags
from packaging.utils import canonicalize_name, parse_wheel_filename
from packaging.version import Version

from proposal import MAX_ARTIFACT, MAX_TOTAL, digest
import wheel_inspection as wheel

from . import acquisition, catalog_store as store
from .artifact_evidence import require

# Core R04 runtime.lock syntax. Keep the hash that direct source review does
# not consume. Never import source-projection or invoke a package resolver.
PIN = re.compile(r"([a-zA-Z0-9][a-zA-Z0-9._-]*)==([0-9][a-zA-Z0-9.+!]*) --hash=(sha256:[0-9a-f]{64})")
MAX_PINS = 32
TAG = "py3-none-any"


def local_target(host, host_id):
    """The check must run with the actual target interpreter."""
    env = default_environment()
    require(host["host_id"] == host_id and host["os"] == env["sys_platform"] == "linux"
            and host["architecture"] == env["platform_machine"]
            and host["python_version"] == env["python_full_version"]
            and env["implementation_name"] == "cpython" and sys.version_info.releaselevel == "final"
            and host["supported_wheel_tags"] == [TAG] and any(str(t) == TAG for t in sys_tags()),
            "HOST_CONTEXT_MISMATCH")
    return dict(env, extra="")


def pins(raw, expected):
    require(digest(raw) == expected, "RUNTIME_LOCK_DIGEST")
    result = {}
    for line in raw.decode("ascii").splitlines():
        if not line or line.startswith("#"):
            continue
        match = PIN.fullmatch(line)
        require(match and len(result) < MAX_PINS, "RUNTIME_LOCK_ROW")
        name, version, sha = match.groups()
        key = canonicalize_name(name, validate=True)
        require(key not in result and str(Version(version)) == version, "RUNTIME_LOCK_CONFLICT")
        filename = f"{key.replace('-', '_')}-{version}-{TAG}.whl"
        require(len(filename) <= 240, "RUNTIME_LOCK_ROW")
        result[key] = (version, sha, filename)
    return result


def _package(filename, raw, env, owners):
    name, version, build, tags = parse_wheel_filename(filename)
    require(not build and tags == wheel.EXPECTED_TAGS and filename.endswith("-" + TAG + ".whl"),
            "PACKAGE_TAG")
    files = wheel.read_archive(raw)
    dist = filename.rsplit("-", 3)[0] + ".dist-info"
    roots = {path.split("/")[0] for path in files}
    require({s for s in roots if s.lower().endswith(".dist-info")} == {dist}, "PACKAGE_IDENTITY")
    wheel.check_record(files, dist + "/RECORD")
    info = wheel.read_headers(files[dist + "/WHEEL"])
    require(wheel.field(info, "Wheel-Version") == "1.0" and not info.get_all("Build")
            and wheel.field(info, "Root-Is-Purelib").lower() == "true"
            and wheel.field(info, "Tag") == TAG, "PACKAGE_TAG")

    # A dependency may expose several imports. Reject shadowing, shared
    # namespaces and startup hooks even when both envelopes are well formed.
    for root in roots - {dist}:
        key = root.casefold().split(".")[0]
        require(key not in ("sitecustomize", "usercustomize") and key not in owners,
                "PACKAGE_PATH_CONFLICT")
        owners.add(key)

    meta = wheel.read_headers(files[dist + "/METADATA"])
    require(canonicalize_name(wheel.field(meta, "Name"), validate=True) == name
            and str(Version(wheel.field(meta, "Version"))) == str(version), "PACKAGE_IDENTITY")
    require(wheel.field(meta, "Metadata-Version") in {"2.1", "2.2", "2.3", "2.4"}
            and not any(meta.get_all(k) for k in ("Requires", "Requires-External", "Dynamic",
                                                   "Provides-Dist", "Obsoletes-Dist")),
            "PACKAGE_METADATA_UNSUPPORTED")
    require(meta.get_all("Requires-Python"), "PYTHON_REQUIREMENT_UNDECLARED")
    spec = wheel.field(meta, "Requires-Python")
    constraint = SpecifierSet(spec)
    require(len(constraint) and Version(env["python_full_version"]) in constraint,
            "PACKAGE_PYTHON_MISMATCH")
    requirements = meta.get_all("Requires-Dist", [])
    require(len(requirements) <= 128, "PACKAGE_REQUIREMENTS_LIMIT")
    active = []
    for field in requirements:
        require(not field.defects and len(field) <= 1024, "PACKAGE_REQUIREMENT")
        req = Requirement(str(field))
        require(req.url is None, "PACKAGE_REFERENCE")
        if req.marker is None or req.marker.evaluate(environment=env):
            require(not req.extras, "PACKAGE_EXTRA")
            active.append(req)
    return {"name": name, "version": str(version), "filename": filename, "sha256": digest(raw),
            "size_bytes": len(raw), "requires_python": spec, "active_requirements": len(active),
            "inactive_requirements": len(requirements) - len(active)}, active


def verify(filename, raw, env, directory, lock_sha):
    """Walk every active edge, including constraints on already visited nodes."""
    directory = store.private(directory)
    locked = pins(store.read_file(directory / "runtime.lock"), lock_sha)
    acquisition._exact_directory(directory, {"runtime.lock"} | {v[2] for v in locked.values()})
    owners = set()
    root, edges = _package(filename, raw, env, owners)
    require(root["name"] not in locked, "PACKAGE_ROOT_REDEFINED")
    pending = [edges]
    packages = {root["name"]: root}
    total = len(raw)
    while pending:
        for req in pending.pop():
            key = canonicalize_name(req.name, validate=True)
            if key not in packages:
                require(key in locked, "PACKAGE_MISSING")
                version, sha, wheel_name = locked[key]
                payload = store.read_file(directory / wheel_name, MAX_ARTIFACT)
                total += len(payload)
                require(total <= MAX_TOTAL, "PACKAGE_SET_LIMIT")
                require(digest(payload) == sha, "PACKAGE_DIGEST")
                item, needs = _package(wheel_name, payload, env, owners)
                require((item["name"], item["version"]) == (key, version), "PACKAGE_IDENTITY")
                packages[key] = item
                pending.append(needs)
            require(Version(packages[key]["version"]) in req.specifier, "PACKAGE_VERSION_CONFLICT")
    require(len(packages) == len(locked) + 1, "PACKAGE_UNREACHABLE")
    return {"runtime_lock_sha256": lock_sha, "root": root,
            "dependencies": [packages[k] for k in sorted(locked)]}
