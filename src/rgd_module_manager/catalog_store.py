"""One private snapshot per Manager prefix, including the signed pair when enrolled."""
from __future__ import annotations

import base64
from contextlib import contextmanager
import fcntl
import json
import os
from pathlib import Path
import stat
import tempfile

from proposal import digest, encode_proposal
from . import installation as inst
from .preview_client import MAX_BYTES

DIRECTORY = ".rgd-manager-catalog"
FORMAT = "openrgd.manager-catalog-state.v0.1-candidate"
PAIRED_FORMAT = "openrgd.manager-catalog-state.v0.2-candidate"
FILES = ("root", "timestamp", "snapshot", "targets", "catalog")
# Six bounded byte strings, base64 expansion and a small fixed header.
STATE_LIMIT = 9 * MAX_BYTES


class CatalogError(ValueError):
    """Fixed local rejection. Never returned verbatim to a client."""


def require(ok):
    if not ok:
        raise CatalogError("CATALOG_UNAVAILABLE")


def private(path):
    # Validate exactly the path we subsequently open, before any home expansion.
    require(Path(path).is_absolute())
    path = inst.trusted_prefix(path)
    require(not path.stat().st_mode & 0o077)
    return path


def read_file(path, limit=MAX_BYTES):
    # Trusted stable parents and same-UID owner, as for the existing prefix.
    require(stat.S_ISREG(path.lstat().st_mode))
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        st = os.fstat(fd)
        require(stat.S_ISREG(st.st_mode) and st.st_uid == os.geteuid()
                and st.st_nlink == 1 and not st.st_mode & 0o077 and 0 < st.st_size <= limit)
        raw = stream.read(limit + 1)
        require(len(raw) == st.st_size)
        return raw


def file_names(scope):
    return FILES + ("published",) if scope.get("paired") else FILES


def _encode(scope, files, phase, attempt):
    # Local damage detection. Authority comes from the owner's pins and TUF.
    require(set(files) == set(file_names(scope)))
    version = PAIRED_FORMAT if scope.get("paired") else FORMAT
    data = {"schema_version": version, "scope": scope, "phase": phase, "attempt": attempt,
            "files": {k: base64.b64encode(v).decode("ascii") for k, v in files.items()}}
    return encode_proposal({"data": data, "sha256": digest(encode_proposal(data))})


def load(directory, scope):
    raw = read_file(private(directory) / "state.json", STATE_LIMIT)
    data = json.loads(raw)["data"]
    phase, attempt = data["phase"], data["attempt"]
    require(phase in ("ready", "pending", "blocked"))
    require(inst.sha_ok(attempt) if phase == "pending" else attempt is None)
    require(data["scope"] == scope and set(data["files"]) == set(file_names(scope)))
    files = {k: base64.b64decode(data["files"][k], validate=True) for k in file_names(scope)}
    require(all(0 < len(v) <= MAX_BYTES for v in files.values()))
    # Exact canonical comparison checks the checksum, format, scope and closed
    # shape, including duplicate keys. Never repair a damaged state from input.
    require(raw == _encode(scope, files, phase, attempt))
    require(digest(files["root"]) == scope["root_sha256"])
    return phase, attempt, files


def publish(directory, scope, files, phase, attempt=None):
    raw = _encode(scope, files, phase, attempt)
    require(len(raw) <= STATE_LIMIT)
    fd, name = tempfile.mkstemp(dir=directory)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(name, directory / "state.json")
        inst.fsync_dir(directory)
    finally:
        Path(name).unlink(missing_ok=True)


def initialize(directory, scope, files):
    # A failed first verification establishes no local trust. Publish a
    # complete directory once, never fill in a missing file on an old prefix.
    require(not inst.exists(directory))
    with tempfile.TemporaryDirectory(dir=directory.parent) as tmp:
        publish(Path(tmp), scope, files, "ready")
        os.rename(tmp, directory)
        inst.fsync_dir(directory.parent)


@contextmanager
def exclusive(prefix):
    # Separate from installation's writer lock. Readers pin their view for
    # their entire serving lifetime. An update cannot race an older reader.
    fd = os.open(prefix, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        yield prefix / DIRECTORY
    finally:
        os.close(fd)
