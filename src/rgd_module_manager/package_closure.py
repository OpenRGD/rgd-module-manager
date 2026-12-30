"""Owner-only offline review of published packages on the current host."""
from __future__ import annotations

import argparse
from pathlib import Path
import sys

from proposal import MAX_METADATA, digest, encode_proposal as encode

from . import acquisition, runtime_lock
from .artifact_evidence import Rejected, require

FORMAT = "openrgd.manager-package-closure.v0.1-candidate"


def review(*, prefix, config, request, lock, host_id, runtimes):
    """Recheck an authenticated acquisition in place without importing packages."""
    with acquisition._verified(prefix=prefix, config=config, request=request, lock=lock) as verified:
        assessment, materials, host, _ = verified
        require(assessment["publication_committed"], "PUBLICATION_REQUIRED")
        env = runtime_lock.local_target(host, host_id)
        inputs = {sha: (pin, path) for sha, pin, path in runtimes}
        require(len(inputs) == len(runtimes) and set(inputs) == {
            r["artifact"]["sha256"] for r in assessment["releases"]
        }, "PACKAGE_SCOPE")
        results = []
        for row in assessment["releases"]:
            sha = row["artifact"]["sha256"]
            filename = row["artifact"]["filename"]
            lock_sha, directory = inputs[sha]
            checked = runtime_lock.verify(filename, materials[sha[7:]][filename], env, directory, lock_sha)
            results.append({"module_id": row["module_id"], "module_version": row["module_version"],
                            "publication_receipt_sha256": row["publication_receipt_sha256"], **checked})
        report = {
            "schema_version": FORMAT, "assessment_sha256": digest(encode(assessment)),
            "lock_sha256": assessment["lock_sha256"], "host_context_sha256": assessment["host_context_sha256"],
            "published_sha256": assessment["published_sha256"], "timestamp_sha256": assessment["timestamp_sha256"],
            "publication_committed": True, "host_profile": "linux-cpython-py3-none-any",
            "package_trust": "OWNER_PINNED_PER_RELEASE", "package_provenance_verified": False,
            "python_version": host["python_version"], "architecture": host["architecture"],
            "marker_environment_sha256": digest(encode(env)), "host_identity_attested": False,
            "host_compatibility_verified": True, "package_dependencies_resolved": True,
            "releases": results, "installation_eligibility": "HOLD",
            "reasons": ["PREVIEW_LOCK_ONLY", "WHEEL_INSTALL_PROFILE_UNAVAILABLE"],
            "grants_authority": False, "installable": False, "installation_performed": False,
            "runtime_evaluated": False, "activation": "HOLD",
        }
        require(len(encode(report)) <= MAX_METADATA, "PACKAGE_REPORT_LIMIT")
        return report


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    for name in ("prefix", "catalog-config", "request", "lock"):
        parser.add_argument("--" + name, required=True, type=Path)
    parser.add_argument("--host-id", required=True)
    parser.add_argument("--runtime", required=True, action="append", nargs=3,
                        metavar=("ARTIFACT_SHA256", "LOCK_SHA256", "DIRECTORY"))
    args = parser.parse_args(argv)
    try:
        report = review(prefix=args.prefix, config=args.catalog_config, request=args.request,
                        lock=args.lock, host_id=args.host_id, runtimes=args.runtime)
    except Exception as exc:
        print(str(exc) if isinstance(exc, Rejected) else "PACKAGE_REJECTED", file=sys.stderr)
        return 2
    sys.stdout.buffer.write(encode(report))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
