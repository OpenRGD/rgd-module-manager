"""Local owner consent and durable, non-executable D.4G evidence.

The trusted Linux owner acts directly at the Manager terminal. There is no
remote role, person/appointment assertion or new network grant in this profile.
"""
import json
import os
import re
import time
from uuid import uuid4

from planning_contract import decode
from proposal import digest, encode_proposal as encode, parse

from . import installation as inst
from .installation import require
from .operation_contract import _proof_binding
from .operations import Review, TTL

POLICY = "openrgd.isolated-wheel-policy.v0.1-candidate"
RECEIPT = "openrgd.isolated-wheel-receipt.v0.1-candidate"
PROFILED_RECEIPT = "openrgd.isolated-wheel-receipt.v0.2-candidate"
APPLICATION_POLICY = "openrgd.application-installation-policy.v0.1-candidate"
APPLICATION_RECEIPT = "openrgd.application-installation-receipt.v0.1-candidate"
APPLICATION_PINS = ("stable_inputs_sha256", "release_policy_sha256", "release_decision_sha256", "requirement_sha256",
                    "site_inventory_sha256", "inventory_source_sha256", "companion_wheel_sha256",
                    "companion_policy_sha256", "companion_attestation_sha256", "producer_lock_sha256",
                    "admission_sha256", "artifact_set_sha256")
PROFILE_PINS = ("release_policy_sha256", "profile_sha256")
PINS = ("prefix_sha256", "lock_sha256", "artifact_sha256", "owner_policy_sha256", "interpreter_sha256")
KEY = ("module_id", "module_version")
EFFECTS = dict(mode=inst.WHEEL_MODE, requires_explicit_approval=True, build_scripts_may_execute=False,
               activation="HOLD", runtime_evaluated=False, actuation_enabled=False, grants_authority=False)


def policy(raw, request_raw):
    doc = parse(raw)
    application = type(doc) is dict and doc.get("schema_version") == APPLICATION_POLICY
    p = inst.shape(raw, ("schema_version", *PINS, *KEY, "host_id", "operator_uid", "extension_sha256",
                         "not_before", "expires_at", "revoked", "grants_authority"), APPLICATION_POLICY if application else POLICY)
    roots = decode("PlanRequest", request_raw)["roots"]
    ext = p["extension_sha256"]
    require(roots == [{k: p[k] for k in KEY}]
            and all(re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9._+-]{0,199}", p[k]) for k in KEY)
            and all(inst.sha_ok(p[k]) for k in PINS)
            and type(ext) is list and (not application or not ext) and all(map(inst.sha_ok, ext)) and ext == sorted(set(ext))
            and type(p["operator_uid"]) is int and p["operator_uid"] > 0
            and type(p["host_id"]) is str and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]{0,95}", p["host_id"])
            and type(p["not_before"]) is type(p["expires_at"]) is int
            and 0 < p["not_before"] < p["expires_at"] <= 9999999999
            and p["revoked"] is False, "WHEEL_POLICY")
    return p


def active(p):
    now = time.time()
    require(p["operator_uid"] == os.geteuid() and p["not_before"] <= now < p["expires_at"],
            "WHEEL_OWNER_DENIED")
    return now


def destination(p):
    return f'modules/{p["module_id"]}/{p["module_version"]}/env'


def audit(j, root):
    """Check history independently of live authority, expiration or catalog availability."""
    p = policy(j["policy_raw"], j["request_raw"])
    plan = parse(j["plan_raw"])
    require(plan["schema_version"] in inst.WHEEL_PLANS, "WHEEL_JOB_INPUT")
    application = plan["schema_version"] == inst.APPLICATION_WHEEL_PLAN
    require(application == (p["schema_version"] == APPLICATION_POLICY), "WHEEL_POLICY_SCOPE")
    if application:
        require(all(inst.sha_ok(plan[k]) for k in APPLICATION_PINS)
                and digest(encode(plan["companion_requirement"])) == plan["requirement_sha256"]
                and "profile_sha256" not in plan and "entry_point" not in plan, "APPLICATION_JOB_INPUT")
    elif plan["schema_version"] == inst.PROFILED_WHEEL_PLAN:
        require(all(inst.sha_ok(plan[k]) for k in PROFILE_PINS), "WHEEL_PROFILE_PINS")
    else:
        require(set(plan).isdisjoint(PROFILE_PINS), "WHEEL_UNEXPECTED_PROFILE")
    expected = dict(schema_version=plan["schema_version"], **EFFECTS, policy_sha256=digest(j["policy_raw"]),
                    request_sha256=digest(j["request_raw"]), destination=destination(p),
                    not_before=p["not_before"], expires_at=p["expires_at"],
                    **{k: p[k] for k in (*PINS, *KEY, "operator_uid", "host_id", "extension_sha256")})
    require(all(encode(plan[k]) == encode(v) for k, v in expected.items())
            and p["prefix_sha256"] == inst.prefix_digest(root)
            and encode(plan) == j["plan_raw"] and digest(j["plan_raw"]) == j["plan_sha256"]
            and inst.sha_ok(plan["inventory_sha256"]), "WHEEL_JOB_INPUT")


def receipt(plan_raw):
    p = parse(plan_raw)
    profiled = p["schema_version"] == inst.PROFILED_WHEEL_PLAN
    version, pins = (PROFILED_RECEIPT, PROFILE_PINS) if profiled else (RECEIPT, ())
    if p["schema_version"] == inst.APPLICATION_WHEEL_PLAN:
        version, pins = APPLICATION_RECEIPT, APPLICATION_PINS
    return dict(schema_version=version, **{k: p[k] for k in pins},
                plan_sha256=digest(plan_raw), local_installation_committed=True,
                local_installation_state="installed_inactive", runtime_evaluated=False, activation="HOLD",
                actuation_enabled=False, grants_authority=False,
                **{k: p[k] for k in (*KEY, *PINS, "mode", "environment_key_sha256", "publication_receipt_sha256",
                                     "inventory_sha256", "file_count", "wheels", "extension_sha256")})


def verify_proof(raw, jid, plan_raw):
    plan = parse(plan_raw)
    proof = _proof_binding(raw, jid, plan_raw, plan)
    require(plan["not_before"] <= proof["approved_at"] < proof["expires_at"] <= plan["expires_at"]
            and proof["target_id"] == plan["host_id"] and proof["scope_sha256"] == plan["prefix_sha256"]
            and proof["grant_sha256"] == plan["policy_sha256"]
            and proof["source_sha256"] == plan["lock_sha256"], "WHEEL_SCOPE_MISMATCH")
    return proof


def _confirm(review):
    """No stdin, caller-supplied yes flag, log of the answer or producer-controlled terminal escapes."""
    jid = review.value["job_id"]
    phrase = inst.approval_phrase(encode(review.value["plan"])) + " JOB " + jid
    terminal_consent(review.result(), "Approve this offline installation only. No build, launch or activation.",
                     phrase, "WHEEL_APPROVAL_REQUIRED")


def terminal_consent(details, message, phrase, error):
    """Owner-only prompt shared by two distinct, digest-bound actions."""
    with open("/dev/tty", "r", encoding="utf-8") as reader, open("/dev/tty", "w", encoding="utf-8") as out:
        require(reader.isatty() and out.isatty(), "WHEEL_TERMINAL_REQUIRED")
        print(json.dumps(details, indent=2, ensure_ascii=True), file=out)
        print(message + "\nType exactly:\n" + phrase,
              file=out, flush=True)
        require(reader.readline(512) == phrase + "\n", error)


class LocalApproval:
    """One volatile review, shared by explicit submit and run. Re-review after restart."""

    def __init__(self, engine, jid, *, policy_raw, request_raw, plan_raw):
        from .jobs import valid_id
        valid_id(jid)
        self.engine = engine
        self.policy = policy(policy_raw, request_raw)
        self.inputs = dict(policy_raw=policy_raw, request_raw=request_raw)
        require(engine._wheel_source is not None and engine.prepare(**self.inputs) == plan_raw,
                "INSTALL_PLAN_CHANGED")
        plan = parse(plan_raw)
        self.last = self.start = active(self.policy)
        self.tick = self.started = time.monotonic()
        value = dict(job_id=jid, review_id=uuid4().hex, service_instance_id=engine._instance,
                     target_id=plan["host_id"], scope_sha256=plan["prefix_sha256"],
                     grant_sha256=plan["policy_sha256"], source_sha256=plan["lock_sha256"],
                     plan_sha256=digest(plan_raw), plan=plan,
                     expires_at=min(int(self.start) + TTL, self.policy["expires_at"]))
        self.review = Review(value, request_raw, self.started + TTL)
        _confirm(self.review)
        self.review.approved_at = int(active(self.policy))
        self.review.state = "APPROVED"
        self.check(jid, plan_raw)

    def revoke(self):
        self.review.state = "REVOKED"

    def check(self, jid, plan_raw):
        review = self.review
        v = review.value
        require(review.state == "APPROVED" and v["job_id"] == jid and v["plan_sha256"] == digest(plan_raw)
                and v["service_instance_id"] == self.engine._instance, "WHEEL_APPROVAL_REQUIRED")
        try:
            require(self.engine._wheel_source.inputs() == self.inputs, "WHEEL_SCOPE_CHANGED")
            now, tick = active(self.policy), time.monotonic()
            require(self.last <= now < v["expires_at"] and self.tick <= tick < review.deadline
                    and self.start + (tick - self.started) < v["expires_at"], "WHEEL_APPROVAL_EXPIRED")
            self.last, self.tick = now, tick
        except Exception:
            self.revoke()
            raise
        proof = {k: val for k, val in v.items() if k != "plan"}
        raw = encode(dict(**proof, review_sha256=review.result()["review_sha256"],
                          approved_at=review.approved_at, build_scripts=False))
        verify_proof(raw, jid, plan_raw)
        return raw
