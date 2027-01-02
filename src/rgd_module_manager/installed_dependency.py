"""Read-only installed dependency evidence, deliberately outside the runtime ABI.

The reviewer provisions exact Registry and policy digests independently. Use
only on a quiescent private site and trusted ancestors. No signer, storage,
package import, Registry writer, installer or CoreAdapter receipt.
"""
import os
from pathlib import Path

from proposal import MAX_METADATA, digest, encode_proposal as encode, parse
from . import application_review as application
from .installation import HEX, require

FORMAT = "openrgd.manager-installed-dependency-review.v0.1-candidate"
RESOLUTION = "sha256:7f9b7f6ddaaa7e12659a60d355bcdab52a40788c8d9a7471568a96fb40910e96"
UNSIGNED = "sha256:1b133acf6a5041dd5e5af03c7f0ef77dcf265dcf8d1fc8841743ff09559d5aa0"
UNSIGNED_CORE = "sha256:1dea33ca020677057411e55894dc55f61c01ef8642901ccc4e27ba732f556efd"
OBSERVATION = "sha256:2e27330b5a5140244880039c7f43c2b87c497a75aef4eb8d4aa290e3ece5fa84"


def _pin(raw, expected, code):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_METADATA
            and type(expected) is str and digest(raw) == expected, code)


def _candidate(owner, namespace):
    """Only the disposable #22 scope is exercised in this profile."""
    commitments = {"decision_sha256", "proposal_sha256", "builder_review_sha256", "review_sha256",
                   "trusted_root_sha256", "timestamp_sha256"}
    versions = {"snapshot_version", "timestamp_version"}
    fixed = dict(schema_version="openrgd.application-owner-review.v0.1-candidate",
                 module_id="org.example.profile", module_version="0.1.0", release="HOLD",
                 publisher_decision_verified=True, registry_decision_verified=True,
                 builder_signature_verified=True, builder_key_separation_verified=True,
                 alternative_candidate_reviews_authenticated=7, held_candidate_review_authenticated=True,
                 independent_companion_builder_verified=False, registry_admitted=False,
                 publication_committed=False, installable=False, grants_authority=False)
    require(namespace == "org.example" and type(owner) is dict and set(owner) == fixed.keys() | commitments | versions
            and all(type(owner[k]) is str and HEX.fullmatch(owner[k]) for k in commitments)
            and all(type(owner[k]) is int and owner[k] > 0 for k in versions)
            and encode({k: owner[k] for k in fixed}) == encode(fixed), "INSTALLED_OWNER_SCOPE")


def _match_report(raw, paired):
    """Constrain dynamic fields before comparing every other byte to the unsigned selection."""
    doc = parse(raw)
    result = parse(paired)
    signed = result["both_signatures_verified"]
    require(type(doc) is dict and encode(doc) == raw and doc.get("provenance_sha256") == digest(paired)
            and doc.get("both_signatures_verified") is signed and doc.get("role_key_separation_checked") is signed,
            "INSTALLED_PROVENANCE_MISMATCH")
    owner = None
    if signed:
        owner = doc.pop("candidate_owner_review", None)
        _candidate(owner, doc.get("role_check_namespace"))
        doc.update(provenance_sha256=UNSIGNED_CORE, both_signatures_verified=False,
                   role_key_separation_checked=False, role_check_namespace=None)
    require(digest(encode(doc)) == UNSIGNED, "INSTALLED_REGISTRY_SCOPE")
    require(doc["material_pins"] == result["material_pins"]
            and doc["core_inventory_sha256"] == result["core_inventory_sha256"]
            and doc["lock_sha256"] == result["lock_sha256"]
            and doc["registry_review_sha256"] == application.REGISTRY
            and doc["resolution_sha256"] == RESOLUTION, "INSTALLED_INPUTS")
    return doc, result, owner


def _source_files(files):
    return {path[len("openrgd/"):]: value for path, value in files.items() if path.startswith("openrgd/")}


def _installed_core(materials, files):
    """Hash the installed source inventory in Profile's existing comparison format."""
    payload = parse(materials)
    source = payload["companion"]["source"]
    sources = _source_files(files)
    core, = (p for p in payload["dependencies"]["packages"] if p["name"] == "rgd")
    inventory = digest(encode(dict(commit=source["git_commit"], version=core["version"],
                                   url=source["repository_uri"] + ".git", source_files=sources)))
    require(len(sources) == payload["companion"]["source_count"]
            and inventory == payload["companion"]["source_inventory_sha256"], "INSTALLED_CORE_INVENTORY")
    return inventory, len(sources), core["sha256"]


def _measure_site(*, site, registry_review, materials, selection_raw, wheels, lock):
    """One walk for both the earlier dependency review and the release comparison."""
    observed, root, files = application._inspect(site=site, registry_review=registry_review, materials=materials,
                                               selection_raw=selection_raw, wheels=wheels, lock=lock)
    _pin(observed, OBSERVATION, "INSTALLED_OBSERVATION")
    inventory, count, wheel = _installed_core(materials, files)
    site = Path(site)
    require(site.resolve(strict=True) == site and os.path.samestat(root, site.lstat()), "INSTALLED_SITE_CHANGED")
    binding = digest(encode(dict(path_sha256=digest(os.fsencode(site)), owner=str(root.st_uid),
                                 device=str(root.st_dev), inode=str(root.st_ino))))
    return dict(site_binding_sha256=binding, site_files=len(files), site_inventory_sha256=digest(encode(files)),
                core_inventory_sha256=inventory, installed_core_files=count, core_wheel_sha256=wheel,
                observation_sha256=digest(observed))


def review(*, site, registry_review, materials, selection_raw, wheels, lock, producer, resolution,
           registry_provenance, registry_sha256, policy_pins, proofs):
    """Replay the selected reports, both DSSE statements if present, and every installed byte."""
    import application_provenance as builds

    _pin(resolution, RESOLUTION, "INSTALLED_RESOLUTION_PIN")
    _pin(registry_provenance, registry_sha256, "INSTALLED_REGISTRY_PIN")
    paired = builds.review(selection_raw=selection_raw, selection_sha256=application.SELECTION,
                           materials=materials, materials_sha256=application.MATERIALS, producer=producer,
                           wheels=wheels, lock=lock, policy_pins=policy_pins, proofs=proofs)
    registry, result, owner = _match_report(registry_provenance, paired)
    measured = _measure_site(site=site, registry_review=registry_review, materials=materials,
                             selection_raw=selection_raw, wheels=wheels, lock=lock)
    require(measured["core_inventory_sha256"] == registry["core_inventory_sha256"], "INSTALLED_COMPANION")
    return encode(dict(schema_version=FORMAT, **measured,
                       registry_review_sha256=application.REGISTRY, resolution_sha256=RESOLUTION,
                       registry_provenance_sha256=registry_sha256, provenance_sha256=digest(paired),
                       material_pins=result["material_pins"], lock_sha256=result["lock_sha256"],
                       signatures=result["signatures"], both_signatures_verified=result["both_signatures_verified"],
                       candidate_decision_sha256=owner["decision_sha256"] if owner else None,
                       installed_payload_verified=True, alternative_approval_count=0, held_documents_approved=False,
                       operational_builders_approved=False, dependency_publishers_verified=False,
                       dependency_trust_admitted=False, release="HOLD", release_blockers=registry["remaining_release_blockers"],
                       build_receipt_issued=False, manager_installed=False, installable=False,
                       runtime_evaluated=False, grants_authority=False))


def verify_current(previous, *, expected_sha256, **inputs):
    """Require the independently selected observation and a full replay after restart."""
    _pin(previous, expected_sha256, "INSTALLED_PREVIOUS_PIN")
    current = review(**inputs)
    require(previous == current, "INSTALLED_STALE_OBSERVATION")
    return current
