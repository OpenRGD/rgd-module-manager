"""Replay a signed release's target evidence on the owner host. Read-only."""
from __future__ import annotations

import argparse
from hashlib import sha256
from itertools import islice
import os
from pathlib import Path
import re
import sys
import sysconfig

import packaging
from packaging.tags import sys_tags
from packaging.version import Version

from proposal import MAX_ARTIFACT, MAX_METADATA, MAX_TOTAL, digest, encode_proposal as encode, parse
import target_evidence as evidence

from . import acquisition, catalog_store as store, runtime_lock
from .artifact_evidence import Rejected, require

FORMAT = "openrgd.manager-target-review.v0.1-candidate"
PUBLISHER_FORMAT = "openrgd.manager-target-review.v0.2-candidate"
FILES = {"release-policy.json", "evidence.json", "runtime.lock"}


def _host(host, host_id, expected):
    env = runtime_lock.local_target(host, host_id)
    selected = evidence.target(env["python_full_version"])
    require(host["architecture"] == "x86_64" and sysconfig.get_config_var("SOABI") == selected["soabi"]
            and packaging.__version__ == "25.0", "TARGET_HOST")
    libc = os.confstr("CS_GNU_LIBC_VERSION")
    require(libc and re.fullmatch(r"glibc [0-9]+\.[0-9]+", libc)
            and Version(libc.split()[1]) >= Version(selected["glibc_floor"]), "TARGET_LIBC")
    with Path(sys.executable).open("rb") as stream:
        actual = sha256()
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            actual.update(block)
    require(expected == "sha256:" + actual.hexdigest(), "TARGET_INTERPRETER")
    return dict(target=selected, observed_libc=libc, interpreter_sha256=expected,
                packaging_version=packaging.__version__, host_identity_attested=False)


def _runtime_files(path, verify_publishers, limit):
    """Read the exact D.4A/B inventory once, including all requested proofs."""
    directory = store.private(path)
    files = {name: store.read_file(directory / name, MAX_METADATA) for name in FILES}
    raw = files["evidence.json"]
    claim = parse(raw)
    require(evidence.checked("Evidence", claim) == raw, "TARGET_ENCODING")
    fixed = FILES | {"origin"} if verify_publishers else FILES
    with os.scandir(directory) as entries:
        names = {e.name for e in islice(entries, len(fixed) + evidence.LIMIT + 1)}
    wheels = names - fixed
    require(fixed <= names and len(wheels) <= evidence.LIMIT
            and wheels == {p["filename"] for p in claim["dependencies"]}, "TARGET_INVENTORY")
    # Only open observed basenames. Never resolve a supplied metadata path.
    for filename in sorted(wheels):
        data = store.read_file(directory / filename, min(limit, MAX_ARTIFACT))
        limit -= len(data)
        files[filename] = data
    if verify_publishers:
        expected = {"owner-policy.json", "producer.lock", *(name + ".json" for name in wheels)}
        folder = acquisition._exact_directory(directory / "origin", expected)
        files["origin"] = {name: store.read_file(folder / name, MAX_METADATA) for name in expected}
    return files


def _publishers(files, owner_sha, policy, evidence_raw, lock, root, wheels, *, builder_sha=None):
    import dependency_origin as origin

    raw = files["owner-policy.json"]
    owner = origin.checked_policy(raw, owner_sha)
    expected = [r["evidence_sha256"] for r in parse(policy)["selections"]]
    require(sorted(expected) == [r["evidence_sha256"] for r in owner["selections"]], "PUBLISHER_SCOPE")
    if builder_sha is not None:
        require(owner["base_policy_sha256"] == builder_sha, "CLI_OWNER_BUILD")
    producer_lock = files["producer.lock"]
    proofs = {name: files[name + ".json"] for name in wheels}
    if builder_sha is not None:
        # D.4F retains bytes. Require the exact canonical form committed by
        # Core's publisher pins so a recheck also detects encoding changes.
        require(all(encode(parse(raw_proof)) == raw_proof for raw_proof in proofs.values()),
                "CLI_PROOF_ENCODING")
    result = origin.verify(raw, owner_sha, evidence_raw, producer_lock, root, lock, wheels, proofs)
    review = dict(publisher_review_sha256=digest(encode(result)), producer_lock_sha256=digest(producer_lock),
                  verified_publishers=len(result["verified"]), dependency_build_provenance_verified=False)
    if builder_sha is not None:
        review["publisher_review"] = result
    return review


def _review(row, receipt, root, owner_sha, files, python, tags, permitted, verify_publishers,
            *, builder_sha=None, cli_scope=None):
    approval = receipt["approval"]
    require(approval["admission_sha256"] == row["admission_sha256"]
            and digest(encode(receipt)) == row["publication_receipt_sha256"], "TARGET_RECEIPT")
    policy = files["release-policy.json"]
    profile = {}
    if cli_scope is None:
        target = policy
        pin = evidence.select(policy, approval, owner_sha, python)
    else:
        import cli_runtime_profile as runtime

        admission, pin = cli_scope
        target, declaration = runtime.resolve(policy, approval, admission, owner_sha, python, pin)
        if declaration is not None:
            profile["runtime_profile"] = runtime.inspect(declaration)
    raw = files["evidence.json"]
    require(digest(raw) == pin, "TARGET_EVIDENCE")
    claim = parse(raw)
    lock = files["runtime.lock"]
    require(digest(lock) == claim["runtime_lock_sha256"], "TARGET_LOCK")
    native = {item["native"]["sha256"] for item in claim["dependencies"] if item["native"]}
    require(native <= permitted, "TARGET_NATIVE_POLICY")
    if native:
        import elftools
        require(elftools.__version__ == "0.32", "TARGET_INSPECTOR")
    payloads = {k: v for k, v in files.items() if k.endswith(".whl")}
    result = evidence.verify(raw, pin, row["artifact"]["filename"], root, python, lock, payloads,
                             license_sha256=claim["source_license_sha256"])
    require(all(tags.intersection(item["tags"]) for item in [result["root"], *result["dependencies"]]),
            "TARGET_LOCAL_TAGS")
    publishers = _publishers(files["origin"], owner_sha, target, raw, lock, root, payloads,
                             builder_sha=builder_sha) if verify_publishers else {}
    return dict(**publishers, **profile, module_id=row["module_id"], module_version=row["module_version"],
                admission_sha256=row["admission_sha256"], artifact_sha256=digest(root),
                publication_receipt_sha256=row["publication_receipt_sha256"],
                release_policy_sha256=digest(policy), owner_policy_sha256=owner_sha,
                evidence_sha256=pin, runtime_lock_sha256=digest(lock),
                dependencies=len(result["dependencies"]), extension_sha256=sorted(native))


def review(*, prefix, config, request, lock, host_id, interpreter_sha256, runtimes, extensions=(),
           verify_publishers=False):
    """Require one policy pin and private directory per acquired artifact."""
    require(type(verify_publishers) is bool, "PUBLISHER_MODE")
    with acquisition._verified(prefix=prefix, config=config, request=request, lock=lock) as verified:
        assessment, materials, host, receipts = verified
        require(assessment["publication_committed"], "PUBLICATION_REQUIRED")
        observed = _host(host, host_id, interpreter_sha256)
        tags = {str(t) for t in sys_tags()}
        supplied = {root: (owner, path) for root, owner, path in runtimes}
        require(len(supplied) == len(runtimes) and set(supplied) == {
            r["artifact"]["sha256"] for r in assessment["releases"]
        }, "TARGET_SCOPE")
        permitted = set(extensions)
        require(len(permitted) == len(extensions), "TARGET_NATIVE_POLICY")
        results = []
        for row in assessment["releases"]:
            sha = row["artifact"]["sha256"]
            root = materials[sha[7:]][row["artifact"]["filename"]]
            receipt = receipts[row["module_id"], row["module_version"]]
            owner, path = supplied[sha]
            files = _runtime_files(path, verify_publishers, MAX_TOTAL - len(root))
            results.append(_review(row, receipt, root, owner, files, host["python_version"],
                                   tags, permitted, verify_publishers))
        require(permitted == {sha for r in results for sha in r["extension_sha256"]},
                "TARGET_NATIVE_POLICY")
        report = dict(schema_version=FORMAT, assessment_sha256=digest(encode(assessment)),
                      lock_sha256=assessment["lock_sha256"], host_context_sha256=assessment["host_context_sha256"],
                      published_sha256=assessment["published_sha256"], timestamp_sha256=assessment["timestamp_sha256"],
                      publication_committed=True, **observed, releases=results,
                      target_evidence_verified=True, package_provenance_verified=False,
                      native_execution_verified=False, environment_verified=False, grants_authority=False,
                      installation_eligibility="HOLD", installable=False, installation_performed=False,
                      activation="HOLD", reasons=["PREVIEW_LOCK_ONLY", "DEPENDENCY_ORIGIN_UNVERIFIED",
                                                  "ISOLATED_ENVIRONMENT_UNVERIFIED"])
        if verify_publishers:
            count = sum(row["verified_publishers"] for row in results)
            require(count == sum(row["dependencies"] for row in results), "PUBLISHER_COUNT")
            report.update(schema_version=PUBLISHER_FORMAT, verified_publishers=count,
                          dependency_publishers_verified=count > 0, dependency_build_provenance_verified=False,
                          reasons=["PREVIEW_LOCK_ONLY", "ISOLATED_ENVIRONMENT_UNVERIFIED"])
            if count:
                report["reasons"].append("DEPENDENCY_BUILD_PROVENANCE_UNVERIFIED")
        require(len(encode(report)) <= MAX_METADATA, "TARGET_REPORT_LIMIT")
        return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("prefix", "catalog-config", "request", "lock"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--host-id", required=True)
    parser.add_argument("--interpreter-sha256", required=True)
    parser.add_argument("--runtime", required=True, action="append", nargs=3,
                        metavar=("ROOT_SHA256", "OWNER_POLICY_SHA256", "DIRECTORY"))
    parser.add_argument("--review-extension-sha256", action="append", default=[])
    parser.add_argument("--verify-publishers", action="store_true",
                        help="require the signed publisher policy and all original attestation bundles")
    args = parser.parse_args(argv)
    try:
        report = review(prefix=args.prefix, config=args.catalog_config, request=args.request,
                        lock=args.lock, host_id=args.host_id, interpreter_sha256=args.interpreter_sha256,
                        runtimes=args.runtime, extensions=args.review_extension_sha256,
                        verify_publishers=args.verify_publishers)
    except Exception as exc:
        print(str(exc) if isinstance(exc, Rejected) else "TARGET_REJECTED", file=sys.stderr)
        return 2
    sys.stdout.buffer.write(encode(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
