"""Acquire an inert offline wheel set under one authenticated preview lock."""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from functools import partial
from itertools import islice
import os
from pathlib import Path
import sys
import tempfile

from catalog_contract import select_preview
from proposal import MAX_TOTAL, digest, encode_proposal as encode, parse

from . import catalog, catalog_store as store, installation as inst
from .artifact_evidence import PROOFS, Rejected, assess, require
from .operation_contract import PROFILE

DIRECTORY = ".rgd-manager-artifacts"
FORMAT = "openrgd.manager-artifact-assessment.v0.1-candidate"
PAIRED_FORMAT = "openrgd.manager-artifact-assessment.v0.2-candidate"


def _input(path):
    path = Path(path)
    store.private(path.parent)
    return store.read_file(path)


def _exact_directory(path, names):
    path = store.private(path)
    with os.scandir(path) as entries:
        actual = {entry.name for entry in islice(entries, len(names) + 1)}
    require(actual == names, "ARTIFACT_INVENTORY")
    return path


def _selection(context, lock_raw, request_raw):
    session = context["preview_session"]
    session.verify_lock(lock_raw, host_raw=context["host_raw"],
                        policy_raw=context["policy_raw"], request_raw=request_raw)
    lock = parse(lock_raw)
    paired = isinstance(session, catalog.PublishedSession)
    snapshot = None if paired else parse(session.retained_bytes)
    selected = {}
    receipts = {}
    for row in lock["releases"]:
        key = row["module_id"], row["module_version"]
        if paired:
            # Every release, including dependencies, must still be selectable.
            admission, receipt = session.select_published(*key)
            receipts[key] = receipt
        else:
            admission = select_preview(snapshot, *key)
        require(row["admission_sha256"] == digest(encode(admission)), "ADMISSION_BINDING")
        name = admission["artifact"]["sha256"][7:]
        require(name not in selected, "AMBIGUOUS_ARTIFACT")
        selected[name] = admission
    require(selected and sum(a["artifact"]["size_bytes"] for a in selected.values()) <= MAX_TOTAL,
            "ARTIFACT_SET_LIMIT")
    return lock, selected, receipts


def _size(files):
    return sum(_size(v) if isinstance(v, dict) else len(v) for v in files.values())


def _read_set(path, selected, *, cli=False):
    path = _exact_directory(path, set(selected))
    result = {}
    total = 0
    proofs = set(PROOFS)
    if cli:
        from .cli_eligibility import DECLARATION
        proofs.update(DECLARATION)
    for name, admission in selected.items():
        art = admission["artifact"]
        filename = art["filename"]
        # The catalog schema bounds the basename. Require the exact directory
        # inventory before opening any member, including owner-supplied proofs.
        names = proofs | {filename}
        folder = _exact_directory(path / name, names | {"runtime"} if cli else names)
        files = {filename: store.read_file(folder / filename, art["size_bytes"])}
        for proof in proofs:
            files[proof] = store.read_file(folder / proof)
        if cli:
            from .target_review import _runtime_files
            files["runtime"] = _runtime_files(folder / "runtime", True, MAX_TOTAL - total - _size(files))
        total += _size(files)
        require(total <= MAX_TOTAL, "ARTIFACT_SET_LIMIT")
        result[name] = files
    return result


def _stage_files(folder, files):
    # Only the closed inventories constructed by a profile reader reach this writer.
    for name, raw in files.items():
        path = folder / name
        if isinstance(raw, dict):
            path.mkdir(mode=0o700)
            _stage_files(path, raw)
        else:
            fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(raw)


def _fresh(context):
    require(context["preview_valid"](), "CATALOG_EXPIRED")


def _commit(directory, destination, materials, read_set, check):
    # Reuse the Manager's local writer and atomic no-replace implementation.
    # This area never contains installed modules or executable entry points.
    with inst.writer_lock(directory.parent):
        inst.ensure_dir(directory)
        store.private(directory)
        with tempfile.TemporaryDirectory(dir=directory, prefix=".pending-") as tmp:
            stage = Path(tmp)
            _stage_files(stage, materials)
            inst.sync_stage(stage)
            require(read_set(stage) == materials, "STAGED_BYTES_CHANGED")
            check()
            inst.publish_noreplace(stage, destination)
            inst.fsync_dir(directory)


def _report(lock, lock_sha, host, rows, session, receipts):
    # A private Registry receipt never promotes the advisory lock.
    paired = isinstance(session, catalog.PublishedSession)
    reasons = ["PREVIEW_LOCK_ONLY", "WHEEL_INSTALL_PROFILE_UNAVAILABLE", "HOST_COMPATIBILITY_UNVERIFIED",
               "PACKAGE_CLOSURE_UNVERIFIED"]
    evidence = {}
    if paired:
        evidence = dict(published_sha256=session.published_sha256, timestamp_sha256=session.timestamp_sha256)
        for row in rows:
            receipt = receipts[row["module_id"], row["module_version"]]
            row["publication_receipt_sha256"] = digest(encode(receipt))
    else:
        reasons.insert(0, "PUBLICATION_NOT_COMMITTED")
    if any(r["declared_python"] == "MISMATCH" for r in rows):
        reasons.append("PYTHON_VERSION_MISMATCH")
    if any(r["declared_python"] == "UNDECLARED" for r in rows):
        reasons.append("PYTHON_REQUIREMENT_UNDECLARED")
    if any(r["requires_dist_count"] for r in rows):
        reasons.append("PACKAGE_LOCK_REQUIRED")
    if any(r["requires_external"] or r["dynamic_metadata"] for r in rows):
        reasons.append("ADDITIONAL_RUNTIME_REVIEW_REQUIRED")
    return {"schema_version": PAIRED_FORMAT if paired else FORMAT,
            "source_kind": "CATALOG_PUBLISHED" if paired else "CATALOG_PREVIEW", **evidence,
            "catalog_scope": lock["catalog_scope"], "lock_sha256": lock_sha,
            "host_context_sha256": lock["host_context_sha256"],
            "planning_policy_sha256": lock["planning_policy_sha256"],
            "declared_python_version": host["python_version"],
            "acquisition": "VERIFIED", "releases": rows,
            "installation_eligibility": "HOLD", "reasons": reasons,
            "assessed_install_profile": PROFILE, "publication_committed": paired,
            "host_compatibility_verified": False, "package_dependencies_resolved": False,
            "installable": False, "installation_performed": False,
            "runtime_evaluated": False, "grants_authority": False}


@contextmanager
def _verified(*, prefix, config, request, lock, source=None, cli=None, application=None, commit_guard=False, application_install=False):
    """Keep the same bytes and catalog lock through the final freshness check."""
    require(application is None or cli is None, "ARTIFACT_PROFILE_CONFLICT")
    if application_install:
        require(commit_guard and application is not None, "APPLICATION_RECHECK_REQUIRED")
    if commit_guard:
        require((cli is not None or application is not None) and source is None, "RECHECK_REQUIRED")
    root = inst.trusted_prefix(prefix)
    directory = root / DIRECTORY
    config_raw = _input(config) if application is not None else None
    with catalog.provision(root, config) as context:
        lock_raw, request_raw = _input(lock), _input(request)
        plan, selected, receipts = _selection(context, lock_raw, request_raw)
        lock_sha = digest(lock_raw)
        destination = directory / lock_sha[7:]
        host = parse(context["host_raw"])
        _fresh(context)
        if inst.exists(directory):
            store.private(directory)
        exists = inst.exists(destination)
        if source is None:
            require(exists, "ARTIFACT_SET_MISSING")
            source = destination
        else:
            require(not Path(source).is_relative_to(root), "ARTIFACT_SOURCE_OVERLAP")
        if cli is not None or application is not None:
            require(receipts and len(receipts) == len(selected), "PUBLICATION_REQUIRED")
        session = context["preview_session"]
        if application is not None:
            from . import application_eligibility as app
            app.check_selection(application, selected, receipts)
            read_set = partial(app.read_set, selected=selected)
        else:
            read_set = partial(_read_set, selected=selected, cli=cli is not None)
        materials = read_set(source)
        if application is not None:
            report = app.assess(root, Path(source), plan, lock_sha, materials, host, context, application)
        elif cli is not None:
            from .cli_eligibility import assess_set
            report = assess_set(root, source, plan, lock_sha, selected, materials, host, session, receipts, cli)
        else:
            rows = [assess(admission, materials[name], host["python_version"])
                    for name, admission in selected.items()]
            report = _report(plan, lock_sha, host, rows, session, receipts)

        def check():
            if application is not None:
                require(_input(request) == request_raw and _input(lock) == lock_raw and _input(config) == config_raw,
                        "APPLICATION_INPUT_CHANGED")
                # The engine checks absence before staging and owns the atomic
                # no-replace boundary. A completed install exists on readback.
                if not application_install:
                    owner = application.publication
                    inst.inspect_parents(root, dict(id=owner.module_id, version=owner.module_version))
            _fresh(context)

        check()
        if not exists:
            _commit(directory, destination, materials, read_set, check)
        if application is not None or source != destination:
            require(read_set(destination) == materials, "RETAINED_BYTES_CHANGED")

        def recheck():
            require(_input(lock) == lock_raw and read_set(destination) == materials,
                    "RETAINED_BYTES_CHANGED")
            check()

        if commit_guard:
            yield report, materials, recheck
        else:
            yield report, materials, host, receipts
        check()


def acquire(*, prefix, config, request, lock, source=None, cli=None, application=None):
    """Explicit source import, or recheck committed materials with no fallback."""
    with _verified(prefix=prefix, config=config, request=request, lock=lock, source=source,
                   cli=cli, application=application) as verified:
        return verified[0]


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("prefix", "catalog-config", "request", "lock"):
        parser.add_argument("--" + name, required=True, type=Path)
    mode = parser.add_mutually_exclusive_group(required=True)
    mode.add_argument("--source", type=Path, help="private, complete offline input directory")
    mode.add_argument("--recheck", action="store_true", help="reverify the retained set only")
    profile = parser.add_mutually_exclusive_group()
    profile.add_argument("--isolated-cli", type=Path, metavar="TARGET_PYTHON",
                         help="require a published CLI set and probe a pinned empty interpreter environment")
    profile.add_argument("--isolated-application", type=Path, metavar="TARGET_PYTHON",
                         help="require an authenticated application and all locked wheels")
    parser.add_argument("--application-selection", type=Path, metavar="OWNER_PINS")
    parser.add_argument("--host-id")
    parser.add_argument("--interpreter-sha256")
    parser.add_argument("--cli-policy", action="append", nargs=2, metavar=("ROOT_SHA256", "OWNER_POLICY_SHA256"))
    parser.add_argument("--review-extension-sha256", action="append")
    args = parser.parse_args(argv)
    try:
        cli = application = None
        if args.isolated_application is not None:
            from .application_eligibility import from_owner
            require(args.cli_policy is None and args.review_extension_sha256 is None, "ARTIFACT_PROFILE_CONFLICT")
            application = from_owner(args.application_selection, args.prefix, args.source,
                                     args.isolated_application, args.interpreter_sha256, args.host_id)
        elif args.application_selection is not None:
            raise Rejected("APPLICATION_MODE_REQUIRED")
        elif args.isolated_cli is not None:
            from .cli_eligibility import Selection
            cli = Selection(args.isolated_cli, args.interpreter_sha256, args.host_id,
                            args.cli_policy or [], args.review_extension_sha256 or [])
        else:
            require(all(item is None for item in (args.host_id, args.interpreter_sha256, args.cli_policy,
                                                  args.review_extension_sha256)), "CLI_MODE_REQUIRED")
        report = acquire(prefix=args.prefix, config=args.catalog_config, request=args.request,
                         lock=args.lock, source=args.source, cli=cli, application=application)
        raw = encode(report)
    except Exception as exc:
        # Never disclose paths, package contents or untrusted verifier messages.
        code = str(exc) if isinstance(exc, Rejected) else "ARTIFACT_REJECTED"
        print(code, file=sys.stderr)
        return 2
    sys.stdout.buffer.write(raw)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
