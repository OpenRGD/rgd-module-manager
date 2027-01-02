"""Inert acquisition of a single authenticated application and its exact pure wheel set."""
from dataclasses import dataclass
import os
from pathlib import Path

from catalog_contract import verify_preview_artifact
from proposal import MAX_ARTIFACT, MAX_METADATA, MAX_TOTAL, digest, encode_proposal as encode, parse

from . import acquisition, application_publication as publication, application_review
from . import catalog_store as store, cli_eligibility, installation as inst
from .artifact_evidence import require

FORMAT = "openrgd.manager-application-eligibility.v0.1-candidate"
OWNER = "openrgd.manager-application-selection.v0.1-candidate"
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
    raw = acquisition._input(path)
    doc = parse(raw)
    require(type(doc) is dict and doc.pop("schema_version", None) == OWNER
            and doc.pop("grants_authority", None) is False, "APPLICATION_OWNER_SCOPE")
    return Selection(interpreter, interpreter_sha256, host_id, publication.Selection(**doc))


def check_selection(selection, selected, receipts):
    """Refuse an unselected release or mixed graph before opening the inbox."""
    require(type(selection) is Selection and type(selection.publication) is publication.Selection
            and inst.sha_ok(selection.interpreter_sha256) and len(selected) == 1, "APPLICATION_SELECTION")
    owner = selection.publication
    key = owner.module_id, owner.module_version
    require(all(type(v) is str and v for v in vars(owner).values())
            and set(receipts) == {key}, "APPLICATION_RELEASE_SCOPE")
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
                  alternative_approval_count=resolution["alternative_approval_count"],
                  pending_alternative_count=pending, held_document_count=held, dependency_publishers_verified=False,
                  dependency_build_provenance_verified=False, operational_approval=False, build_receipt_issued=False,
                  candidate_plan_eligible=True, isolated_plan_eligible=False, installation_eligibility="HOLD",
                  reasons=reasons,
                  installation_performed=False, installable=False, runtime_evaluated=False,
                  activation="HOLD", grants_authority=False)
    require(len(encode(report)) <= MAX_METADATA, "APPLICATION_REPORT_LIMIT")
    return report
