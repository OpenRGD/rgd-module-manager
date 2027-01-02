"""Read-only application release review under the existing Manager catalog lock."""
from dataclasses import dataclass

import application_release as release
from catalog_contract import need
from proposal import MAX_METADATA, digest, encode_proposal as encode, parse

from . import application_review, installed_dependency
from .catalog import PublishedSession, provision

FORMAT = "openrgd.manager-application-publication.v0.1-candidate"
RELEASE_FORMAT = "openrgd.manager-application-publication.v0.2-candidate"


@dataclass(frozen=True)
class Selection:
    """Trusted owner inputs, separate from the bundle and the delivered policy."""
    module_id: str
    module_version: str
    namespace: str
    receipt_sha256: str
    policy_sha256: str
    decision_sha256: str
    application_policy_sha256: str
    companion_policy_sha256: str


@dataclass(frozen=True)
class ReleaseSelection(Selection):
    """Select the separate release decision explicitly. No policy-based upgrade."""
    release_decision_sha256: str


def inspect(*, prefix, config, selection, policy_raw, manifest_raw, descriptor_bytes, decision_raw,
            resolution_raw, selection_raw, materials, producer, lock, wheels, proofs):
    """Authenticate the current pair before interpreting an application policy.

    Rebuild the exact signed materials, including companion evidence. No
    resolution, acquisition, runtime imports, installation or journal calls.
    """
    with provision(prefix, config) as context:
        return _inspect_current(context, selection=selection, policy_raw=policy_raw, manifest_raw=manifest_raw,
                                descriptor_bytes=descriptor_bytes, decision_raw=decision_raw,
                                resolution_raw=resolution_raw, selection_raw=selection_raw, materials=materials,
                                producer=producer, lock=lock, wheels=wheels, proofs=proofs)


def _inspect_current(context, *, selection, policy_raw, manifest_raw, descriptor_bytes, decision_raw,
                     resolution_raw, selection_raw, materials, producer, lock, wheels, proofs):
    """Reuse an open, authenticated session without reopening the prefix or releasing its lock."""
    need(type(selection) in (Selection, ReleaseSelection), "APPLICATION_SELECTION_REQUIRED")
    release_selected = type(selection) is ReleaseSelection
    options = {}
    if release_selected:
        need(type(selection.release_decision_sha256) is str, "APPLICATION_RELEASE_DECISION_PIN")
        options = dict(release_decision_sha256=selection.release_decision_sha256, resolution_raw=resolution_raw)
    session = context["preview_session"]
    need(isinstance(session, PublishedSession), "APPLICATION_PUBLISHED_SESSION_REQUIRED")
    admission, receipt = session.select_published(selection.module_id, selection.module_version)
    need(digest(encode(receipt)) == selection.receipt_sha256, "APPLICATION_RECEIPT_PIN")
    need(type(decision_raw) is bytes and 0 < len(decision_raw) <= MAX_METADATA
         and digest(decision_raw) == selection.decision_sha256 == admission["inspection_sha256"]
         and type(resolution_raw) is bytes and 0 < len(resolution_raw) <= MAX_METADATA
         and digest(resolution_raw) == installed_dependency.RESOLUTION, "APPLICATION_DECISION_PIN")
    doc = release.resolve(admission, receipt, policy_raw, expected_policy_sha256=selection.policy_sha256,
                          namespace=selection.namespace, decision_sha256=selection.decision_sha256,
                          resolution_sha256=installed_dependency.RESOLUTION, manifest_raw=manifest_raw,
                          descriptor_bytes=descriptor_bytes, producer=producer, selection_raw=selection_raw,
                          selection_sha256=application_review.SELECTION, materials=materials,
                          materials_sha256=application_review.MATERIALS, lock=lock, wheels=wheels, proofs=proofs,
                          policy_pins=dict(application=selection.application_policy_sha256,
                                           companion=selection.companion_policy_sha256), **options)
    decision = parse(decision_raw)
    need(type(decision) is dict and decision.get("schema_version") == "openrgd.application-owner-decision.v0.1-candidate"
         and decision.get("scope") == "APPLICATION_CANDIDATE_REVIEW_ONLY"
         and decision.get("builder_policy_sha256") == doc["policy_sha256"]
         and decision.get("materials_sha256") == doc["payload_review_sha256"]
         and all(decision.get(k) == doc[k] for k in (
             "module_id", "module_version", "publisher_namespace", "manifest_sha256", "proposal_sha256",
             "companion_wheel_sha256", "attestation_sha256", "resolution_sha256", "lock_sha256"))
         and all(decision.get(k) is False for k in ("publication_committed", "installable", "grants_authority")),
         "APPLICATION_DECISION_SCOPE")
    need(context["preview_valid"](), "APPLICATION_PUBLICATION_EXPIRED")
    report = dict(schema_version=FORMAT, module_id=doc["module_id"], module_version=doc["module_version"],
                  publication_receipt_sha256=selection.receipt_sha256, release_policy_sha256=selection.policy_sha256,
                  published_sha256=session.published_sha256, timestamp_sha256=session.timestamp_sha256,
                  binding_sha256=admission["provenance_review_sha256"], authority_context_sha256=admission["authority_context_sha256"],
                  owner_decision_sha256=selection.decision_sha256, resolution_sha256=doc["resolution_sha256"],
                  lock_sha256=doc["lock_sha256"], companion_wheel_sha256=doc["companion_wheel_sha256"],
                  core_inventory_sha256=doc["core_inventory_sha256"], artifact_sha256=doc["artifact_sha256"],
                  paired_review_sha256=doc["paired_review_sha256"], both_signatures_verified=True,
                  selectable_as_published=True, publication_scope=doc["scope"], dependency_publishers_verified=False,
                  operational_approval=False, installation_eligibility="HOLD", build_receipt_issued=False,
                  runtime_evaluated=False, installable=False, grants_authority=False)

    if release_selected:
        # Only interpret the new fields after byte-for-byte reconstruction
        # under the authenticated pair and all independent selection pins.
        choice = parse(policy_raw)["release_decision"]
        report.update(schema_version=RELEASE_FORMAT, publication_scope=choice["scope"],
                      release_decision_sha256=selection.release_decision_sha256,
                      release_admission_verified=True, alternative_approval_count=len(choice["alternatives"]),
                      held_document_disposition=choice["held_documents"][0]["disposition"],
                      historical_origin=choice["historical_origin"],
                      companion_requirement=choice["companion_requirement"])
    return report
