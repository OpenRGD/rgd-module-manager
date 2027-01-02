"""Inert acquisition of a single authenticated application and its exact pure wheel set."""
from dataclasses import dataclass, fields
import os
from pathlib import Path

from catalog_contract import verify_preview_artifact
from proposal import MAX_ARTIFACT, MAX_METADATA, MAX_TOTAL, digest, encode_proposal as encode, parse

from . import acquisition, application_publication as publication, application_review
from . import catalog_store as store, cli_eligibility, installation as inst
from .artifact_evidence import require

FORMAT = "openrgd.manager-application-eligibility.v0.1-candidate"
OWNER = "openrgd.manager-application-selection.v0.1-candidate"
RELEASE_OWNER = "openrgd.manager-application-selection.v0.2-candidate"
RELEASE_FORMAT = "openrgd.manager-application-eligibility.v0.2-candidate"
BUILDERS = ("application", "companion")
PROOFS = ("policy", "attestation")
METADATA = {"manifest.json", "descriptor.json", "decision.json", "resolution.json", "release-policy.json",
            "selection.json", "materials.json", "producer-materials.json", "requirements.lock"}
METADATA.update(f"{role}.{proof}" for role in BUILDERS for proof in PROOFS)


@dataclass(frozen=True)
class Selection:
    """Independent host and release pins. Never populate these from the artifact set."""
    interpreter: Path
    interpreter_sha256: str
    host_id: str
    publication: publication.Selection


def from_owner(path, prefix, source, interpreter, interpreter_sha256, host_id):
    require(path is not None and not path.is_relative_to(prefix)
            and (source is None or not path.is_relative_to(source)), "APPLICATION_OWNER_PATH")
    return _decode_owner(acquisition._input(path), interpreter, interpreter_sha256, host_id)


def _decode_owner(raw, interpreter, interpreter_sha256, host_id):
    doc = parse(raw)
    require(type(doc) is dict and doc.pop("grants_authority", None) is False, "APPLICATION_OWNER_SCOPE")
    version = doc.pop("schema_version", None)
    require(version in (OWNER, RELEASE_OWNER), "APPLICATION_OWNER_SCOPE")
    owner_type = publication.ReleaseSelection if version == RELEASE_OWNER else publication.Selection
    require(doc.keys() == {item.name for item in fields(owner_type)}, "APPLICATION_OWNER_FIELDS")
    return Selection(interpreter, interpreter_sha256, host_id, owner_type(**doc))


def check_selection(selection, selected, receipts):
    """Refuse an unselected release or mixed graph before opening the inbox."""
    require(type(selection) is Selection
            and type(selection.publication) in (publication.Selection, publication.ReleaseSelection)
            and inst.sha_ok(selection.interpreter_sha256) and len(selected) == 1, "APPLICATION_SELECTION")
    owner = selection.publication
    key = owner.module_id, owner.module_version
    require(all(type(v) is str and v for v in vars(owner).values())
            and set(receipts) == {key}, "APPLICATION_RELEASE_SCOPE")
    if type(owner) is publication.ReleaseSelection:
        require(inst.sha_ok(owner.release_decision_sha256), "APPLICATION_RELEASE_DECISION_PIN")
    admission, = selected.values()
    receipt = receipts[key]
    require(not admission["dependencies"] and digest(encode(receipt)) == owner.receipt_sha256
            and receipt["approval"]["release_policy_sha256"] == owner.policy_sha256
            and admission["inspection_sha256"] == owner.decision_sha256
            and admission["builder_policy_sha256"] == owner.application_policy_sha256,
            "APPLICATION_PUBLICATION_PIN")


def read_set(path, *, selected):
    """Only the independently pinned Core inventory can supply wheel basenames and bounds."""
    path = acquisition._exact_directory(path, set(selected))
    (name, admission), = selected.items()
    folder = acquisition._exact_directory(path / name, METADATA | {"wheelhouse"})
    files = {key: store.read_file(folder / key, MAX_METADATA) for key in METADATA}
    require(digest(files["materials.json"]) == application_review.MATERIALS
            and digest(files["selection.json"]) == application_review.SELECTION, "APPLICATION_INVENTORY_PIN")
    graph = parse(files["materials.json"])["dependencies"]
    items = graph["packages"]
    names = {p["filename"] for p in items}
    require(len(names) == len(items) and all(Path(n).name == n and n.endswith(".whl") for n in names)
            and admission["artifact"]["filename"] in names, "APPLICATION_WHEEL_NAMES")
    require(acquisition._size(files) + sum(p["size_bytes"] for p in items) <= MAX_TOTAL, "ARTIFACT_SET_LIMIT")
    wheelhouse = acquisition._exact_directory(folder / "wheelhouse", names)
    wheels = {}
    for item in items:
        filename, size = item["filename"], item["size_bytes"]
        require(size <= MAX_ARTIFACT or filename in graph["large_pure"], "APPLICATION_WHEEL_LIMIT")
        raw = store.read_file(wheelhouse / filename, size)
        require(len(raw) == size and digest(raw) == item["sha256"], "APPLICATION_WHEEL_MISMATCH")
        wheels[filename] = raw
    verify_preview_artifact(admission, wheels[admission["artifact"]["filename"]])
    return {name: dict(files, wheelhouse=wheels)}


def assess(prefix, source, plan, lock_sha, materials, host, context, selection):
    """Revalidate all evidence inside the acquisition session, before committing any bytes."""
    (name, files), = materials.items()
    release = publication._inspect_current(
        context, selection=selection.publication, policy_raw=files["release-policy.json"],
        decision_raw=files["decision.json"], manifest_raw=files["manifest.json"],
        descriptor_bytes={"extensions/on-demand.json": files["descriptor.json"]},
        resolution_raw=files["resolution.json"], producer=files["producer-materials.json"],
        selection_raw=files["selection.json"], materials=files["materials.json"],
        lock=files["requirements.lock"], wheels=files["wheelhouse"],
        proofs={r: {k: files[f"{r}.{k}"] for k in PROOFS} for r in BUILDERS})
    payload = parse(files["materials.json"])
    graph = payload["dependencies"]
    resolution = parse(files["resolution.json"])
    require(graph["target"]["python"] == host["python_version"] and resolution["lock_sha256"] == graph["lock_sha256"]
            and resolution["materials_sha256"] == application_review.MATERIALS, "APPLICATION_TARGET_SCOPE")
    observed, tags = cli_eligibility._probe(prefix, source, host, selection)
    packages = graph["packages"]
    require(observed["target"] == graph["target"] and all(
        p["native"] is None and tags.intersection(p["tags"]) for p in packages), "APPLICATION_TARGET")

    # The deployment lock, package lock and publication receipt have distinct meanings.
    inventory = {key: digest(files[key]) for key in METADATA}
    inventory["wheelhouse"] = {p["filename"]: p["sha256"] for p in packages}
    scope = dict(prefix_sha256=inst.prefix_digest(prefix), host_id=host["host_id"],
                 interpreter_path_sha256=digest(os.fsencode(selection.interpreter)), **observed,
                 host_context_sha256=plan["host_context_sha256"], planning_policy_sha256=plan["planning_policy_sha256"],
                 catalog_scope=plan["catalog_scope"], lock_sha256=lock_sha, publication=release,
                 artifact_set_sha256=digest(encode({name: inventory})))
    pending = sum(row["decision"] == "OWNER_APPROVAL_REQUIRED" for row in resolution["dependencies"])
    held = sum(row["decision"] == "OWNER_APPROVAL_REQUIRED" for row in resolution["held_documents"])
    admitted = type(selection.publication) is publication.ReleaseSelection
    approvals = resolution["alternative_approval_count"]
    if admitted:
        require(release["release_admission_verified"] is True and release["alternative_approval_count"] == pending
                and held == 1 and release["held_document_disposition"] == "RETAIN_OPAQUE_DATA_ONLY",
                "APPLICATION_RELEASE_COVERAGE")
        approvals, pending = pending, 0
        reasons = []
    else:
        reasons = ["OFFLINE_APPLICATION_CANDIDATE_ONLY", "OPERATIONAL_BUILDER_APPROVAL_REQUIRED"]
        if pending:
            reasons.append("ALTERNATIVE_DEPENDENCY_TRUST_APPROVAL_REQUIRED")
        if held:
            reasons.append("HELD_DEPENDENCY_DOCUMENT")
    reasons.extend(["TRUSTED_COMPANION_RECEIPT_REQUIRED", "AUTHORIZED_APPLICATION_OPERATION_REQUIRED"])
    report = dict(schema_version=FORMAT, **scope, environment_key_sha256=digest(encode(scope)),
                  acquisition="VERIFIED", source_kind="CATALOG_PUBLISHED", publication_committed=True,
                  assessed_install_profile="ISOLATED_APPLICATION_CANDIDATE", wheel_count=len(packages),
                  artifact_set_bytes=acquisition._size(files), member_count=graph["member_count"],
                  resource_count=len(payload["application"]["resources"]), producer_lock_sha256=graph["lock_sha256"],
                  package_dependencies_resolved=True, target_compatibility_verified=True, host_compatibility_verified=False,
                  alternative_approval_count=approvals,
                  pending_alternative_count=pending, held_document_count=held, dependency_publishers_verified=False,
                  dependency_build_provenance_verified=False, operational_approval=False, build_receipt_issued=False,
                  candidate_plan_eligible=True, isolated_plan_eligible=False, installation_eligibility="HOLD",
                  reasons=reasons,
                  installation_performed=False, installable=False, runtime_evaluated=False,
                  activation="HOLD", grants_authority=False)
    if admitted:
        report.update(schema_version=RELEASE_FORMAT, release_admission_verified=True,
                      pending_held_document_count=0, companion_receipt_verified=False)
    require(len(encode(report)) <= MAX_METADATA, "APPLICATION_REPORT_LIMIT")
    return report


def compare_companion(*, prefix, config, request, lock, application, site, registry_review,
                      expected_observation_sha256=None):
    """Compare a quiescent private site to retained release evidence under one catalog lock.

    This observation never claims who installed the site. JobJournal and an
    authorized InstallationEngine operation are required for an actual receipt.
    """
    from .installed_dependency import _measure_site

    require(type(application) is Selection and type(application.publication) is publication.ReleaseSelection,
            "APPLICATION_RELEASE_REQUIRED")
    with acquisition._verified(prefix=prefix, config=config, request=request, lock=lock,
                               application=application, commit_guard=True) as (report, materials, guard):
        release = report["publication"]
        requirement = release["companion_requirement"]
        files, = materials.values()
        measured = _measure_site(site=site, registry_review=registry_review, materials=files["materials.json"],
                                 selection_raw=files["selection.json"], wheels=files["wheelhouse"],
                                 lock=files["requirements.lock"])
        require(measured["core_inventory_sha256"] == requirement["inventory_sha256"]
                and measured["installed_core_files"] == requirement["source_count"]
                and measured["core_wheel_sha256"] == requirement["wheel_sha256"],
                "APPLICATION_COMPANION_MISMATCH")
        observation = encode(dict(schema_version="openrgd.manager-application-companion-observation.v0.1-candidate",
                                  scope="RELEASE_COMPARISON_ONLY", **measured,
                                  requirement_sha256=digest(encode(requirement)), assessment_sha256=digest(encode(report)),
                                  publication_receipt_sha256=release["publication_receipt_sha256"],
                                  release_decision_sha256=release["release_decision_sha256"],
                                  deployment_lock_sha256=report["lock_sha256"], host_id=report["host_id"],
                                  prefix_sha256=report["prefix_sha256"], environment_key_sha256=report["environment_key_sha256"],
                                  installed_payload_verified=True, manager_installed=False, companion_receipt_verified=False,
                                  build_receipt_issued=False, installation_eligibility="HOLD", installable=False,
                                  runtime_evaluated=False, grants_authority=False))
        if expected_observation_sha256 is not None:
            require(inst.sha_ok(expected_observation_sha256) and digest(observation) == expected_observation_sha256,
                    "APPLICATION_COMPANION_CHANGED")
        guard()
        return observation
