"""Legacy native/source adapter extracted from the reviewed Registry v0.1.

Source: OpenRGD/rgd-modules 0268b3748042d04fd3561553616388368881e04a
rgd_registry/core.py blob 20f8595d6326e3630ea1b6a5fccf0372aa0d9d1e; MIT OpenRGD contributors.
Functions listed in UPSTREAM_PINS.json are retained exactly for compatibility.
The status body is adapted to accept a trusted descriptor and explicit path.
No registry catalog, install orchestration or process lifecycle here.
"""
from __future__ import annotations
import hashlib
import json
import platform
import re
import subprocess
import sys
from pathlib import Path

CONTRACT_VERSION = "0.1.0-candidate"
_ID = re.compile(r"^[a-z][a-z0-9]*(?:\.[a-z][a-z0-9-]*)+$")
_VERSION = re.compile(r"^[0-9]+\.[0-9]+\.[0-9]+$")

class RegistryError(Exception):
    """Legacy-compatible fixed adapter failure type."""

def _read_json(path: Path) -> dict:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (ValueError, OSError) as exc:
        raise RegistryError(f"cannot parse {path}: {exc}") from exc
    if not isinstance(value, dict):
        raise RegistryError(f"JSON object required in {path}")
    return value


def _check_identity(module_id: object, version: object) -> None:
    if not isinstance(module_id, str) or not _ID.fullmatch(module_id):
        raise RegistryError("invalid module id")
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        raise RegistryError("invalid semantic version")


def _install_location(item: dict, prefix: Path) -> Path:
    # Validated identifiers cannot contain '/' or '..' path traversal segments.
    _check_identity(item["id"], item["version"])
    return prefix / "modules" / item["id"] / item["version"]


def _digest(path: Path) -> str:
    hash_ = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(1024 * 1024), b""):
            hash_.update(chunk)
    return "sha256:" + hash_.hexdigest()


def _source_tree_digest(source: Path) -> str:
    """Tamper-evident source fingerprint, never software attestation."""
    if source.is_symlink() or not source.is_dir():
        raise RegistryError("source directory is missing or a symlink")
    digest = hashlib.sha256()
    total = 0
    for item in sorted(source.rglob("*")):
        if item.is_symlink():
            raise RegistryError("installed source contains a symbolic link")
        if not item.is_file():
            if not item.is_dir():
                raise RegistryError("installed source contains an unsupported file type")
            continue
        relative = item.relative_to(source).as_posix().encode("utf-8")
        size = item.stat().st_size
        total += size
        if total > 128 * 1024 * 1024:
            raise RegistryError("installed source exceeds size limit")
        digest.update(len(relative).to_bytes(8, "big"))
        digest.update(relative)
        digest.update(size.to_bytes(8, "big"))
        with item.open("rb") as stream:
            for chunk in iter(lambda: stream.read(1024 * 1024), b""):
                digest.update(chunk)
    return "sha256:" + digest.hexdigest()


def _run(argv: list[str], *, cwd: Path | None = None) -> str:
    try:
        result = subprocess.run(
            argv,
            cwd=cwd,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=1200,
        )
    except (OSError, subprocess.TimeoutExpired, subprocess.CalledProcessError) as exc:
        detail = getattr(exc, "stderr", None)
        if isinstance(detail, bytes):
            detail = detail.decode("utf-8", "replace")
        raise RegistryError(
            f"command {argv[0]!r} failed: {(detail or str(exc))[-1500:]}"
        ) from exc
    return result.stdout.strip()


def _fetch_pinned(item: dict, dest: Path) -> None:
    git_url = item["source"]["git_url"]
    commit = item["source"]["commit_sha"]
    _run(["git", "init", "--quiet", str(dest)])
    _run(["git", "-C", str(dest), "remote", "add", "origin", git_url])
    _run(["git", "-C", str(dest), "fetch", "--depth=1", "origin", commit])
    _run(["git", "-C", str(dest), "checkout", "--detach", "FETCH_HEAD"])
    head = _run(["git", "-C", str(dest), "rev-parse", "HEAD"])
    if head != commit:
        raise RegistryError("downloaded git commit differs from registry pin")


def _verify_upstream_manifest(source: Path, item: dict) -> None:
    data = _read_json(source / item["source"]["module_manifest"])
    required = {
        "module_id": item["id"],
        "module_version": item["version"],
        "non_actuating": True,
        "automatic_motion_on_load": False,
        "active_calibration_supported": False,
        "registry_status": "proposal-only",
    }
    for key, expected in required.items():
        if data.get(key) != expected:
            raise RegistryError(f"upstream module manifest mismatch: {key}")
    if set(data.get("capabilities", [])) != set(item["capabilities"]):
        raise RegistryError("upstream declared capabilities differ from registry")
    cargo = source / "Cargo.toml"
    lock = source / "Cargo.lock"
    for path in (cargo, lock, source / "module.openrgd.json"):
        if path.is_symlink() or not path.is_file():
            raise RegistryError("Cargo/manifest file missing or symbolic link")
    package_text = cargo.read_text(encoding="utf-8")
    lock_text = lock.read_text(encoding="utf-8")
    section = re.search(r"(?ms)^\[package\]\s*(.*?)(?=^\[|\Z)", package_text)
    if section is None:
        raise RegistryError("Cargo.toml is missing the [package] section")
    def cargo_property(name: str) -> str | None:
        match = re.search(
            rf'(?m)^\s*{name}\s*=\s*"([^"]+)"', section.group(1)
        )
        return match.group(1) if match else None
    if cargo_property("name") != item["distribution"]["package"] or cargo_property(
        "version"
    ) != item["version"]:
        raise RegistryError("Cargo package name/version mismatch")
    package = re.escape(item["distribution"]["package"])
    version = re.escape(item["version"])
    if not re.search(
        rf'(?m)^name = "{package}"\nversion = "{version}"$', lock_text
    ):
        raise RegistryError("Cargo.lock package version mismatch")


def _host() -> str:
    machine = platform.machine().lower()
    if machine in ("x86_64", "amd64"):
        machine = "x86_64"
    return f"{sys.platform}-{machine}"


def _install_metadata(destination: Path) -> dict:
    metadata_file = destination / "installed.json"
    if metadata_file.is_symlink() or not metadata_file.is_file():
        raise RegistryError("installation metadata missing or unsafe")
    return _read_json(metadata_file)


def inspect_at(item: dict, final: Path) -> dict:
    """Verify legacy installed bytes at an explicit private path."""
    if final.is_symlink():
        return {"module_id": item["id"], "version": item["version"], "status": "tampered"}
    if not final.is_dir():
        return {"module_id": item["id"], "version": item["version"], "status": "not_installed"}
    try:
        recorded = _install_metadata(final)
        if any(
            recorded.get(k) != v
            for k, v in {
                "module_id": item["id"],
                "version": item["version"],
                "source_commit": item["source"]["commit_sha"],
                "registry_contract": CONTRACT_VERSION,
            }.items()
        ):
            raise RegistryError("installed metadata disagrees with catalog")
        if recorded.get("source_tree_sha256") != _source_tree_digest(final / "source"):
            raise RegistryError("installed source digest mismatch")
        _verify_upstream_manifest(final / "source", item)
        mode = recorded.get("status")
        if mode == "ready":
            if (final / "bin").is_symlink():
                raise RegistryError("installed binary directory must not be a symlink")
            executable = final / "bin" / item["distribution"]["binary"]
            if executable.is_symlink() or not executable.is_file():
                raise RegistryError("binary is missing or a symbolic link")
            if _digest(executable) != recorded.get("binary_sha256"):
                raise RegistryError("installed executable integrity check failed")
            return {
                "module_id": item["id"],
                "version": item["version"],
                "status": "ready",
                "binary": str(executable.resolve()),
                "binary_sha256": recorded["binary_sha256"],
                "source_commit": recorded["source_commit"],
            }
        if mode == "source_only":
            return {"module_id": item["id"], "version": item["version"], "status": "source_only"}
        raise RegistryError("unknown installed state")
    except (RegistryError, OSError, ValueError):
        return {"module_id": item["id"], "version": item["version"], "status": "tampered"}
