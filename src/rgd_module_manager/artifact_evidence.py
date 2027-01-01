"""Static, offline checks for an exact, already selected Registry admission.

This module runs only in the owner's acquisition process. No catalog signing,
publisher keys, private ledger, source checkout, rebuild or provider import.
"""
from __future__ import annotations

from jsonschema import Draft202012Validator
from packaging.requirements import Requirement
from packaging.specifiers import SpecifierSet
from packaging.version import Version
from referencing import Resource

import provenance
import wheel_inspection as wheel
from catalog_contract import verify_preview_artifact
from proposal import digest, encode_proposal as encode, parse

PROOFS = {"proposal.json": "proposal_sha256", "policy.json": "builder_policy_sha256",
          "envelope.json": "attestation_sha256", "provenance.json": "provenance_review_sha256"}
# Data only from Core #90. Keep its projection generators out of this process.
PROJECTED_SCHEMA = "sha256:aa836fb982019ae749a6626b07049ccdd94fa95060799756ec396a2a357a90f4"


class Rejected(ValueError):
    """Fixed local diagnostic. Never grants authority."""


def require(condition, code):
    if not condition:
        raise Rejected(code)


def _profiles(policy, report):
    if policy.get("schema_version") == "openrgd.builder-policy.v0.1-candidate":
        provenance.checked("BuilderPolicy", policy)
        provenance.checked("ProvenanceReview", report)
        return False

    # Resolve references against the existing v0.1 registry, without loading
    # the Registry writer or importing the projected source/build harness.
    schema_path = provenance.ROOT.parent / "v0.2.0/schemas/build-provenance.schema.json"
    raw = schema_path.read_bytes()
    require(digest(raw) == PROJECTED_SCHEMA, "PROVENANCE_SCHEMA_PIN")
    schema = parse(raw)
    registry = provenance.REGISTRY.with_resource(schema["$id"], Resource.from_contents(schema))
    for kind, value in (("BuilderPolicy", policy), ("ProvenanceReview", report)):
        validator = Draft202012Validator({"$ref": schema["$id"] + "#/$defs/" + kind}, registry=registry)
        require(validator.is_valid(value), "PROVENANCE_PROFILE")
    return True


def _provenance(admission, claim, files):
    policy = parse(files["policy.json"])
    report = parse(files["provenance.json"])
    projected = _profiles(policy, report)
    art = admission["artifact"]
    require(all(report[k] == policy[k] == admission[k] for k in ("module_id", "module_version"))
            and all(report[k] == policy[k] == claim[k] for k in ("repository_uri", "git_commit"))
            and report["policy_sha256"] == admission["builder_policy_sha256"]
            and all(report[k] == admission[k] for k in
                    ("inspection_sha256", "proposal_sha256", "attestation_sha256"))
            and report["artifact_filename"] == art["filename"]
            and report["artifact_sha256"] == art["sha256"]
            and report["builder_id"] == policy["builder_id"]
            and report["builder_public_key_sha256"] == digest(bytes.fromhex(policy["builder_public_key"])),
            "PROVENANCE_BINDING")

    # The catalog commits to both the policy (including the public key) and
    # the exact Registry-reviewed statement. Never trust a key from the envelope.
    statement, payload = provenance.verify_envelope(files["envelope.json"], policy)
    require(digest(payload) == report["statement_sha256"]
            and statement["_type"] == provenance.STATEMENT_TYPE
            and statement["predicateType"] == provenance.PREDICATE_TYPE, "STATEMENT_BINDING")
    definition = statement["predicate"]["buildDefinition"]
    params = definition["externalParameters"]
    invocation = statement["predicate"]["runDetails"]["metadata"]["invocationId"]
    require(provenance.INVOCATION.fullmatch(invocation)
            and statement["predicate"]["runDetails"]["builder"]["id"] == policy["builder_id"]
            and definition["buildType"] == policy["build_type"]
            and params["repository"] == claim["repository_uri"] and params["commit"] == claim["git_commit"],
            "SOURCE_BINDING")
    subjects = [{"name": art["filename"], "digest": {"sha256": art["sha256"][7:]}}]
    if projected:
        require(report["artifact_size_bytes"] == art["size_bytes"]
                and all(report[k] == policy[k] for k in
                        ("artifact_filename", "artifact_sha256", "artifact_size_bytes",
                         "projection_sha256", "materials_sha256", "python", "build_type"))
                and params["policySha256"] == admission["builder_policy_sha256"]
                and definition["resolvedDependencies"] == [{
                    "uri": "urn:openrgd:projected-build-materials:v0.2-candidate",
                    "digest": {"sha256": policy["materials_sha256"][7:]}}],
                "PROJECTION_BINDING")
        subjects.append({"name": "source-projection.json",
                         "digest": {"sha256": report["projection_sha256"][7:]}})
    else:
        require(statement == provenance.expected_statement(policy, art["filename"], art["sha256"], invocation),
                "STATEMENT_BINDING")
    require(statement["subject"] == subjects, "SUBJECT_BINDING")
    return report


def _inspect(admission, claim, proposal, raw):
    art = admission["artifact"]
    archive = wheel.read_archive(raw)
    manifests = [n for n in archive if n.count("/") == 1 and n.endswith("/module.openrgd.json")]
    require(len(manifests) == 1, "WHEEL_MANIFEST")
    manifest = archive[manifests[0]]
    require(digest(manifest) == admission["manifest_sha256"], "MANIFEST_BINDING")
    m = parse(manifest)
    require(all(m[k] == admission[k] for k in
                ("module_id", "module_version", "dependencies", "functional_roles", "display_name")),
            "MANIFEST_BINDING")
    prefix = manifests[0].split("/")[0] + "/"
    names = [e["path"] for e in m["extension_descriptors"]]
    names.extend(f["descriptor"]["path"] for f in m["command_facades"])
    descriptors = {name: archive[prefix + name] for name in names}
    inspected = wheel.inspect_wheel(manifest, descriptors, {art["slot_id"]: raw},
                                    encode(claim), proposal, art["filename"])
    require(digest(encode(inspected)) == admission["inspection_sha256"], "INSPECTION_BINDING")
    info = art["filename"].rsplit("-", 3)[0] + ".dist-info/METADATA"
    return wheel.read_headers(archive[info])


def _requirements(headers, python_version):
    python = "UNDECLARED"
    if headers.get_all("Requires-Python"):
        spec = wheel.field(headers, "Requires-Python")
        require(bool(spec.strip()), "INVALID_PYTHON_CONSTRAINT")
        python = "MATCH" if Version(python_version) in SpecifierSet(spec) else "MISMATCH"
    requirements = headers.get_all("Requires-Dist", [])
    for header in requirements:
        require(not header.defects, "INVALID_PACKAGE_REQUIREMENT")
        Requirement(str(header))  # Parse only. No marker evaluation or downloads.
    return {"declared_python": python, "requires_dist_count": len(requirements),
            "requires_external": bool(headers.get_all("Requires-External")),
            "dynamic_metadata": bool(headers.get_all("Dynamic"))}


def assess(admission, files, python_version):
    """Verify exact bytes first, then inspect the inert archive and signed evidence."""
    raw = _committed_wheel(admission, files)
    proposal = files["proposal.json"]
    claim = parse(proposal)["source_claim"]
    report = _provenance(admission, claim, files)
    headers = _inspect(admission, claim, proposal, raw)
    return _assessment(admission, report, claim, headers, python_version)


def _committed_wheel(admission, files):
    art = admission["artifact"]
    raw = files[art["filename"]]
    verify_preview_artifact(admission, raw)
    for name, field in PROOFS.items():
        require(digest(files[name]) == admission[field], "EVIDENCE_DIGEST")
    return raw


def _assessment(admission, report, claim, headers, python_version):
    art = admission["artifact"]
    return {
        "module_id": admission["module_id"], "module_version": admission["module_version"],
        "admission_sha256": digest(encode(admission)), "artifact": art,
        "provenance_review_sha256": admission["provenance_review_sha256"],
        "inspection_sha256": admission["inspection_sha256"],
        "attestation_sha256": admission["attestation_sha256"],
        "builder_policy_sha256": admission["builder_policy_sha256"],
        "builder_public_key_sha256": report["builder_public_key_sha256"],
        "reservation_receipt_sha256": admission["reservation_receipt_sha256"],
        "git_commit": claim["git_commit"], "provenance_profile": report["schema_version"],
        "artifact_bytes_verified": True, "builder_signature_verified": True,
        "registry_inspection_matched": True, "build_replayed": False,
        **_requirements(headers, python_version),
    }
