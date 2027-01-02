"""Read-only comparison of a quiescent, disposable application site.

The evidence is deliberately distinct from an InstallationEngine receipt.
Never import a reviewed package, resolve a command or follow a RECORD path.
"""
from base64 import urlsafe_b64encode
import csv
from hashlib import sha256
from io import StringIO
import os
from pathlib import Path
import re
import stat

from proposal import digest, encode_proposal as encode, parse
from .installation import require

FORMAT = "openrgd.manager-application-observation.v0.2-candidate"
# Local review decisions, never supplied by a caller or read from a wheel.
SELECTION = "sha256:5fae1ea624a722dfdf47f369ba96a090fdc670e6b2610d843ee4f115b924efb0"
MATERIALS = "sha256:1a8c279230a09ae1bcddc038bc7adec41a17ee6ab3a4b3e2671cf6d5157be2e7"
REGISTRY = "sha256:c361ad754e8d71406612d13d34bd8f419aeef525119129d4e3e4006208730bcf"
# Pip rewrites RECORD. Allow rows for only these declared wrappers and
# never traverse them. Their bytes and the interpreter are outside this review.
WRAPPERS = {"markdown_it_py": "markdown-it", "pygments": "pygmentize",
            "rgd_profile": "rgd-profile", "rgd": "rgd", "typer": "typer"}


def _row(path, data):
    value = urlsafe_b64encode(sha256(data).digest()).rstrip(b"=").decode("ascii")
    return path, "sha256=" + value, str(len(data))


def _records(raw):
    try:
        for row in csv.reader(StringIO(raw.decode("utf-8"), newline=""), strict=True):
            require(len(row) == 3, "APPLICATION_RECORD")
            yield tuple(row)
    except (csv.Error, UnicodeError) as exc:
        raise ValueError("APPLICATION_RECORD") from exc


def _check_record(path, original, installed):
    folder = path.rsplit("/", 1)[0]
    expected = set(_records(original))
    expected.add(_row(folder + "/INSTALLER", b"pip\n"))
    expected.add(_row(folder + "/REQUESTED", b""))
    wrapper = WRAPPERS.get(folder.split("-", 1)[0])
    for row in _records(installed):
        name, check, length = row
        if wrapper and name == "../../../bin/" + wrapper:
            require(re.fullmatch(r"sha256=[A-Za-z0-9_-]{43}", check)
                    and re.fullmatch(r"[1-9][0-9]{0,5}", length), "APPLICATION_WRAPPER_ROW")
            wrapper = None
        else:
            require(row in expected, "APPLICATION_RECORD")
            expected.remove(row)
    require(not expected and wrapper is None, "APPLICATION_RECORD_COVERAGE")


def _compare(site, expected):
    """Match exact directory membership. Only read bounded regular owner files."""
    directories = {str(d) for path in expected for d in Path(path).parents if d != Path(".")}
    inventory = {}
    pending = set(expected)
    site = Path(site)
    require(site.is_absolute() and site.resolve(strict=True) == site, "APPLICATION_SITE")
    dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW

    def walk(fd, prefix):
        st = os.fstat(fd)
        require(st.st_uid == os.geteuid() and not st.st_mode & 0o022, "APPLICATION_DIRECTORY")
        with os.scandir(fd) as entries:
            for entry in entries:
                name = prefix + entry.name
                if name in directories:
                    directories.remove(name)
                    require(entry.is_dir(follow_symlinks=False), "APPLICATION_DIRECTORY")
                    child = os.open(entry.name, dir_flags, dir_fd=fd)
                    try:
                        walk(child, name + "/")
                    finally:
                        os.close(child)
                    continue
                require(name in pending and entry.is_file(follow_symlinks=False), "APPLICATION_FILE")
                pending.remove(name)
                original = expected[name]
                record = name.endswith(".dist-info/RECORD")
                limit = len(original) + 4096 if record else len(original)
                flags = os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW
                with os.fdopen(os.open(entry.name, flags, dir_fd=fd), "rb") as stream:
                    info = os.fstat(stream.fileno())
                    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
                            and not info.st_mode & 0o7133 and info.st_size <= limit, "APPLICATION_FILE")
                    raw = stream.read(limit + 1)
                    require(len(raw) == info.st_size, "APPLICATION_FILE")
                if record:
                    _check_record(name, original, raw)
                else:
                    require(raw == original, "APPLICATION_CHANGED")
                inventory[name] = sha256(raw).hexdigest()

    root = os.open(site, dir_flags)
    try:
        identity = os.fstat(root)
        walk(root, "")
    finally:
        os.close(root)
    require(not directories and not pending, "APPLICATION_MISSING")
    return identity, inventory


def observe(*, site, registry_review, materials, selection_raw, wheels, lock):
    """Check selected staged data only. Site and its parents must be under test-owner control."""
    raw, _, _ = _inspect(site=site, registry_review=registry_review, materials=materials,
                         selection_raw=selection_raw, wheels=wheels, lock=lock)
    return raw


def _inspect(*, site, registry_review, materials, selection_raw, wheels, lock):
    """Reuse the checked bytes from the same directory walk for the installed inventory."""
    from application_admission import replay

    require(type(registry_review) is bytes and len(registry_review) <= 8192
            and digest(registry_review) == REGISTRY, "APPLICATION_REGISTRY_PIN")
    review = parse(registry_review)
    require(review["materials_sha256"] == MATERIALS and review["selection_sha256"] == SELECTION
            and review["release"] == "HOLD" and review["technical_review"] == "PASS"
            and review["registry_admitted"] is False and review["grants_authority"] is False
            and review["installable_by_manager"] is False, "APPLICATION_REVIEW")
    doc, archives = replay(materials=materials, materials_sha256=MATERIALS, lock=lock, wheels=wheels,
                           selection_raw=selection_raw, selection_sha256=SELECTION)
    require(doc["producer_materials_sha256"] == review["producer_materials_sha256"]
            and doc["companion"]["source_inventory_sha256"] == review["core_inventory_sha256"]
            and doc["dependencies"]["lock_sha256"] == review["lock_sha256"], "APPLICATION_INPUTS")
    expected = {}
    for archive in archives.values():
        record, = (key for key in archive if key.endswith(".dist-info/RECORD"))
        folder = record.rsplit("/", 1)[0]
        additions = {folder + "/INSTALLER": b"pip\n", folder + "/REQUESTED": b""}
        require(archive.keys().isdisjoint(additions) and expected.keys().isdisjoint(archive)
                and expected.keys().isdisjoint(additions), "APPLICATION_COLLISION")
        expected.update(archive)
        expected.update(additions)
    identity, inventory = _compare(site, expected)
    raw = encode(dict(schema_version=FORMAT, materials_sha256=MATERIALS, registry_review_sha256=REGISTRY,
                       lock_sha256=review["lock_sha256"], core_inventory_sha256=review["core_inventory_sha256"],
                       application_resources=doc["application"]["resources"], wheel_count=len(archives),
                       producer_materials_sha256=review["producer_materials_sha256"],
                       missing_external_publisher_reviews=review["missing_external_publisher_reviews"],
                       dependency_publishers_verified=False, site_files=len(expected), payload_verified=True,
                       release_blockers=review["release_blockers"],
                       release="HOLD", executable_verified=False, build_receipt_issued=False,
                       manager_installed=False, installable=False, runtime_evaluated=False, grants_authority=False))
    return raw, identity, inventory
