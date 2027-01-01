"""EXT-01C.6 candidate. Closed JSON grammar shared by both ends of a separate profile."""
from __future__ import annotations

import json
from uuid import uuid4

from jsonschema import Draft202012Validator
from referencing import Resource
from proposal import digest, encode_proposal, parse
from service_contract import MAX_FRAME, REGISTRY, SCHEMA as READ_SCHEMA

VERSION = "0.1.0"
CAL = "org.openrgd.calibration"
RELEASE = "0.2.0"
COMMIT = "81700401e2fa6d370a86b6c1f5a48802bc5f1fc7"
DESCRIPTOR = "sha256:4fbab765dd05185a497433b393280525234958ecdd41f9de05113f5b1b4559a6"
PROFILE = "openrgd-install/1"
SERVICE = "console"
OPERATOR = "operator"
BOTH = (SERVICE, OPERATOR)
ERRORS = ("DENIED", "SCOPE_CHANGED", "INSTANCE_CHANGED", "SOURCE_CHANGED", "NOT_FOUND",
          "PLAN_CHANGED", "APPROVAL_REQUIRED", "APPROVAL_EXPIRED", "REVOKED", "BUILD_CONSENT",
          "CONFLICT", "BUSY", "NOT_QUEUED", "NO_RECEIPT", "OUTCOME_UNKNOWN", "UNAVAILABLE")


class Rejected(ValueError):
    pass


def require(ok, code):
    if not ok:
        raise Rejected(code)


def obj(**properties):
    return {"type": "object", "properties": properties, "required": list(properties),
            "additionalProperties": False}


def ref(name):
    return {"$ref": "#/$defs/" + name}


def fixed(value):
    return {"const": value}


def choice(*values):
    return {"enum": list(values)}


def label(pattern):
    return {"type": "string", "pattern": "^" + pattern + r"(?![\s\S])"}


ID = label("[0-9a-f]{32}")
SHA = label("sha256:[0-9a-f]{64}")
NAME = label("[A-Za-z0-9][A-Za-z0-9._-]{0,95}")
TIME = {"type": "integer", "minimum": 1, "maximum": 9999999999}
BOOL = {"type": "boolean"}
NO = fixed(False)
MODE = choice("source_only", "build")
MODES = {"type": "array", "items": MODE, "minItems": 1, "maxItems": 2, "uniqueItems": True}
KEY = dict(module_id=fixed(CAL), module_version=fixed(RELEASE))
JOB = {"$ref": READ_SCHEMA["$id"] + "#/$defs/JobStatus"}
BOUND = dict(job_id=ID, plan_sha256=SHA)
REF = dict(**BOUND, review_sha256=SHA)
CONTEXT = dict(service_instance_id=ID, target_id=NAME, scope_sha256=SHA, grant_sha256=SHA,
               source_sha256=SHA, expires_at=TIME)
DEFS = {
    "Principal": obj(issuer=NAME, subject=NAME, certificate_sha256=SHA),
    "Grant": obj(schema_version=fixed("openrgd.install-grant.v0.1-candidate"), target_id=NAME,
                 prefix_sha256=SHA, console=ref("Principal"), operator=ref("Principal"),
                 not_before=TIME, expires_at=TIME, revoked=BOOL, modes=MODES,
                 allow_cancel=BOOL, allow_reconcile=BOOL),
    "Plan": obj(schema_version=fixed("openrgd.legacy-install-plan.v0.1-candidate"), **KEY,
                mode=MODE, registry_contract=fixed("0.1.0-candidate"), descriptor_sha256=fixed(DESCRIPTOR),
                source_commit=fixed(COMMIT), host_profile=NAME, prefix_sha256=SHA, policy_sha256=SHA,
                request_sha256=SHA, build_scripts_may_execute=BOOL, requires_explicit_approval=fixed(True),
                publisher_verified=NO, publication_committed=NO, grants_authority=NO),
    "Review": obj(**BOUND, **CONTEXT, review_id=ID, plan=ref("Plan")),
    "Decision": obj(review=ref("Review"), review_sha256=SHA,
                    state=choice("PENDING", "APPROVED", "REVOKED", "EXPIRED", "CONSUMED")),
    "Proof": obj(**REF, **CONTEXT, review_id=ID, approved_at=TIME, build_scripts=BOOL),
    "Receipt": obj(schema_version=fixed("openrgd.legacy-install-receipt.v0.1-candidate"), **KEY,
                   mode=MODE, plan_sha256=SHA, descriptor_sha256=fixed(DESCRIPTOR),
                   source_commit=fixed(COMMIT), source_tree_sha256=SHA,
                   binary_sha256={"anyOf": [SHA, fixed(None)]}, installed_metadata_sha256=SHA,
                   local_installation_state=choice("source_only", "ready"), local_installation_committed=fixed(True),
                   publisher_verified=NO, build_provenance_verified=NO, publication_committed=NO,
                   runtime_evaluated=NO, actuation_enabled=NO, grants_authority=NO),
}

# Method -> allowed direct peers, exact parameters, success result.
METHODS = {
    "operations.describe": (BOTH, obj(), ref("Capabilities")),
    "install.prepare": ((SERVICE,), obj(job_id=ID, source_kind=fixed("LEGACY_LOCAL"), source_sha256=SHA,
                                      request_utf8={"type": "string", "minLength": 1, "maxLength": 1024}), ref("Decision")),
    "install.review": (BOTH, obj(job_id=ID), ref("Decision")),
    "install.approve": ((OPERATOR,), obj(**REF, confirm_build_scripts=BOOL), ref("Decision")),
    "install.revoke": ((OPERATOR,), obj(**REF), ref("Decision")),
    "jobs.submit": ((SERVICE,), obj(**REF), JOB),
    "jobs.run": ((SERVICE,), obj(**REF), JOB),
    "jobs.get": (BOTH, obj(job_id=ID), JOB),
    "jobs.receipt": (BOTH, obj(**BOUND), obj(job_id=ID, receipt_sha256=SHA, receipt=ref("Receipt"))),
    "jobs.cancel": ((OPERATOR,), obj(**BOUND), JOB),
    "jobs.reconcile": ((OPERATOR,), obj(**BOUND), JOB),
}
DEFS["Capabilities"] = obj(profile=fixed(PROFILE), role=choice(*BOTH), **KEY,
    methods={"type": "array", "uniqueItems": True, "items": choice(*METHODS), "maxItems": len(METHODS)},
    modes=MODES, prefix_sha256=SHA, descriptor_sha256=fixed(DESCRIPTOR), source_sha256=SHA,
    scope_sha256=SHA, grant_sha256=SHA, expires_at=TIME, approval_seconds=fixed(300),
    auto_retry=NO, auto_start=NO, grants_authority=NO)
BASE = dict(abi_version=fixed(VERSION), request_id=ID, service_instance_id=ID, target_id=NAME,
            method=choice(*METHODS), grants_authority=NO)
REQ = "openrgd.manager-install-request.v0.1-candidate"
RES = "openrgd.manager-install-response.v0.1-candidate"
DEFS["Request"] = obj(schema_version=fixed(REQ), **BASE, params={"type": "object"})
DEFS["Response"] = obj(schema_version=fixed(RES), **BASE, request_sha256=SHA,
                       status=choice("OK", "ERROR"), result={}, error={})
DEFS["Request"]["allOf"] = [
    {"if": {"properties": {"method": fixed(name)}}, "then": {"properties": {"params": params}}}
    for name, (_, params, _) in METHODS.items()]
DEFS["Response"]["oneOf"] = [
    {"properties": {"status": fixed("OK"), "method": fixed(name), "error": fixed(None), "result": result}}
    for name, (_, _, result) in METHODS.items()] + [
    {"properties": {"status": fixed("ERROR"), "result": fixed(None), "error": choice(*ERRORS)}}]
SCHEMA = {"$schema": "https://json-schema.org/draft/2020-12/schema",
          "$id": "urn:openrgd:manager-install:v0.1-candidate", "$defs": DEFS,
          "oneOf": [ref("Request"), ref("Response")]}
REGISTRY_V1 = REGISTRY.with_resource(SCHEMA["$id"], Resource.from_contents(SCHEMA))
VALIDATORS = {key: Draft202012Validator({"$ref": SCHEMA["$id"] + "#/$defs/" + key},
                                       registry=REGISTRY_V1) for key in DEFS}


def check(kind, value):
    require(VALIDATORS[kind].is_valid(value), "BAD_" + kind.upper())
    return value


def decode(kind, raw):
    require(type(raw) is bytes and 0 < len(raw) <= MAX_FRAME, "FRAME_LIMIT")
    return check(kind, parse(raw))


def verify_proof(raw, jid, plan_raw):
    """Reconstruct the committed review from the journal, including the nonce."""
    return _proof_binding(raw, jid, plan_raw, decode("Plan", plan_raw))


def _proof_binding(raw, jid, plan_raw, plan):
    """Common digest checks after profile-specific plan validation."""
    proof = decode("Proof", raw)
    review = {k: proof[k] for k in (*BOUND, *CONTEXT, "review_id")}
    review["plan"] = plan
    require(proof["job_id"] == jid and proof["plan_sha256"] == digest(plan_raw)
            and proof["build_scripts"] == (review["plan"]["mode"] == "build")
            and proof["approved_at"] < proof["expires_at"] <= proof["approved_at"] + 300
            and digest(encode_proposal(review)) == proof["review_sha256"], "DENIED")
    return proof


def request(instance, target, method, params):
    q = dict(schema_version=REQ, abi_version=VERSION, request_id=uuid4().hex,
             service_instance_id=instance, target_id=target, method=method, params=params,
             grants_authority=False)
    return encode_proposal(check("Request", q))


def validate_response(raw, reply):
    q, r = decode("Request", raw), decode("Response", reply)
    require(all(q[k] == r[k] for k in BASE) and r["request_sha256"] == digest(raw), "CORRELATION")
    if r["status"] == "ERROR":
        return r
    p, v = q["params"], r["result"]
    method = q["method"]
    if method == "operations.describe":
        require(set(v["methods"]) <= {k for k, (roles, _, _) in METHODS.items() if v["role"] in roles}, "ROLE")
        return r
    bound = v
    if method.startswith("install."):
        bound = v["review"]
        plan = bound["plan"]
        require(digest(encode_proposal(bound)) == v["review_sha256"]
                and bound["service_instance_id"] == q["service_instance_id"]
                and bound["target_id"] == q["target_id"]
                and digest(encode_proposal(plan)) == bound["plan_sha256"]
                and plan["build_scripts_may_execute"] == (plan["mode"] == "build"), "PLAN_BINDING")
        if "request_utf8" in p:
            request_raw = p["request_utf8"].encode()
            require(plan["request_sha256"] == digest(request_raw)
                    and parse(request_raw)["mode"] == plan["mode"]
                    and bound["source_sha256"] == p["source_sha256"], "REQUEST_BINDING")
        if "review_sha256" in p:
            require(v["review_sha256"] == p["review_sha256"], "REVIEW_BINDING")
        if method == "install.approve":
            require(v["state"] == "APPROVED" and p["confirm_build_scripts"] == plan["build_scripts_may_execute"],
                    "REVIEW_BINDING")
        if method == "install.revoke":
            require(v["state"] == "REVOKED", "REVIEW_BINDING")
    elif method == "jobs.receipt":
        item = v["receipt"]
        built = item["mode"] == "build"
        require(v["receipt_sha256"] == digest(encode_proposal(item))
                and item["plan_sha256"] == p["plan_sha256"]
                and (item["binary_sha256"] is not None) == built
                and item["local_installation_state"] == ("ready" if built else "source_only"), "RECEIPT_BINDING")
    else:
        require((v["module_id"], v["module_version"]) == (CAL, RELEASE), "RELEASE_BINDING")
    require(bound["job_id"] == p["job_id"], "JOB_BINDING")
    if "plan_sha256" in p and method != "jobs.receipt":
        require(bound["plan_sha256"] == p["plan_sha256"], "PLAN_BINDING")
    return r


def response(raw, result=None, error=None):
    q = decode("Request", raw)
    wire = encode_proposal(dict(schema_version=RES, **{k: q[k] for k in BASE},
                                request_sha256=digest(raw), status="ERROR" if error else "OK",
                                result=result, error=error))
    validate_response(raw, wire)
    return wire


def schema_bytes():
    return (json.dumps(SCHEMA, indent=2) + "\n").encode()


if __name__ == "__main__":
    import sys
    Draft202012Validator.check_schema(SCHEMA)
    sys.stdout.buffer.write(schema_bytes())
