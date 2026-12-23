"""One-shot operator for an independently provisioned synthetic lab. No Console imports."""
from __future__ import annotations

import os
from pathlib import Path
import ssl
import sys
import termios
import time

from jsonschema import Draft202012Validator
from proposal import digest, encode_proposal, parse
from rgd_module_manager import operation_contract as abi
from rgd_module_manager.installation import REQUEST
from rgd_module_manager.operation_transport import call
from rgd_module_manager.operations import private, read_private

REFERENCE = Draft202012Validator(abi.obj(**abi.REF))
PINS = Draft202012Validator(abi.obj(
    profile=abi.fixed("independent-operator-lab/1"), port=dict(type="integer", minimum=1024, maximum=65535),
    instance=abi.ID, target=abi.fixed("cal-lab-1"), expected_review=abi.SHA,
    prefix=abi.SHA, scope=abi.SHA, grant=abi.SHA,
    modes=abi.MODES, source=abi.SHA, policy=abi.SHA, owner_cert=abi.SHA, operator_cert=abi.SHA,
    grant_expiry=abi.TIME, allow_cancel=abi.BOOL, allow_reconcile=abi.BOOL))


def reference(raw):
    abi.require(type(raw) is bytes and 0 < len(raw) <= 512, "BAD_REFERENCE")
    ref = parse(raw)
    abi.require(REFERENCE.is_valid(ref), "BAD_REFERENCE")
    return ref


def cert(directory, name):
    return digest(ssl.PEM_cert_to_DER_cert(read_private(directory / name).decode("ascii")))


def _check_pins(directory, expected):
    abi.require(parse(read_private(directory / "owner.json")) == expected
                and cert(directory, "manager.pem") == expected["owner_cert"]
                and cert(directory, "cert.pem") == expected["operator_cert"], "SCOPE_CHANGED")


class OwnerRejected(abi.Rejected):
    """Correlated, typed owner response, distinct from local validation errors."""


def _rpc(directory, pins, method, params):
    _check_pins(directory, pins)
    raw = abi.request(pins["instance"], pins["target"], method, params)
    reply = abi.validate_response(raw, call(directory, pins["port"], raw))
    if reply["status"] != "OK":
        raise OwnerRejected(reply["error"])
    return reply["result"]


def _read(directory, pins, ref):
    caps = _rpc(directory, pins, "operations.describe", {})
    methods = {m for m, (roles, _, _) in abi.METHODS.items() if abi.OPERATOR in roles}
    for action in ("cancel", "reconcile"):
        if not pins["allow_" + action]:
            methods.remove("jobs." + action)
    abi.require(caps["role"] == abi.OPERATOR and set(caps["methods"]) == methods
                and caps["modes"] == pins["modes"] and caps["expires_at"] == pins["grant_expiry"]
                and all(caps[k + "_sha256"] == pins[k] for k in ("scope", "prefix", "grant", "source")),
                "SCOPE_CHANGED")
    decision = _rpc(directory, pins, "install.review", {"job_id": ref["job_id"]})
    r = decision["review"]
    plan = r["plan"]
    # Response validator already checks the request, instance, target, job,
    # closed Calibration release, descriptor, source commit and canonical digests.
    raw = encode_proposal(dict(schema_version=REQUEST, module_id=abi.CAL,
                               module_version=abi.RELEASE, mode=plan["mode"], grants_authority=False))
    abi.require(r["plan_sha256"] == ref["plan_sha256"] and decision["review_sha256"] == ref["review_sha256"]
                and plan["mode"] in pins["modes"] and plan["prefix_sha256"] == pins["prefix"]
                and plan["policy_sha256"] == pins["policy"] and plan["request_sha256"] == digest(raw)
                and all(r[k + "_sha256"] == pins[k] for k in ("grant", "scope", "source"))
                and r["expires_at"] <= pins["grant_expiry"], "PLAN_CHANGED")
    return decision


def _display(pins, decision, left):
    r = decision["review"]
    # All owner fields have passed the closed ASCII grammar. Keep complete
    # commitments visible in the private terminal, never send them to logs.
    return ("ISOLATED LAB / INSTALL ONLY / NO ACTIVATION\n"
            "Human, appointment, holder and current authority NOT VERIFIED\n"
            f"Manager certificate {pins['owner_cert']}\n"
            f"Approval expires at {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(r['expires_at']))}"
            f" (at most {left} s remaining)\n"
            + "\n".join(f"{key} = {value}" for key, value in r.items() if key != "plan")
            + "\n" + "\n".join(f"{key} = {value}" for key, value in r["plan"].items())
            + "\nreview_sha256 = " + decision["review_sha256"]
            + "\nInstallation does not verify provenance, safety or runtime health.")


def decide(identity, raw, ask):
    """The sole write is a single explicit operator approval. Never replay it."""
    ref = reference(raw)
    directory = private(identity)
    pins = parse(read_private(directory / "owner.json"))
    abi.require(PINS.is_valid(pins), "BAD_CONTEXT")
    abi.require(pins["expected_review"] == ref["review_sha256"], "UNSELECTED_REVIEW")
    first = _read(directory, pins, ref)
    if first["state"] != "PENDING":
        return "OBSERVED_" + first["state"]
    expires = first["review"]["expires_at"]
    start, mono = time.time(), time.monotonic()
    abi.require(0 < expires - start <= 300, "APPROVAL_EXPIRED")
    build = first["review"]["plan"]["mode"] == "build"
    prompt = _display(pins, first, int(expires - start))
    if build:
        prompt += "\nWARNING: building may execute source-controlled build scripts."
    if ask(prompt + "\nType CONFIRM and the full review digest, or leave blank: ") != (
            "CONFIRM " + ref["review_sha256"]):
        return "LEFT_WITHOUT_APPROVAL"
    if build and ask("Build scripts may execute code. Type BUILD to consent: ") != "BUILD":
        return "LEFT_WITHOUT_APPROVAL"
    current = _read(directory, pins, ref)
    abi.require(current == first, "REVIEW_CHANGED")
    now, elapsed = time.time(), time.monotonic() - mono
    abi.require(0 <= elapsed < expires - start and abs(now - start - elapsed) <= 1
                and now < expires, "APPROVAL_EXPIRED")
    try:
        result = _rpc(directory, pins, "install.approve", dict(**ref, confirm_build_scripts=build))
        abi.require(result == dict(first, state="APPROVED"), "REVIEW_CHANGED")
        return "OWNER_APPROVED"
    except (ValueError, OSError) as exc:
        if isinstance(exc, OwnerRejected) and str(exc) not in ("OUTCOME_UNKNOWN", "UNAVAILABLE"):
            return "OWNER_" + str(exc)
        # Ambiguous delivery. Observe the same reference only. Even APPROVED
        # on re-read does not attribute the decision to this request.
        try:
            return "ACK_UNCONFIRMED_OBSERVED_" + _read(directory, pins, ref)["state"]
        except (ValueError, OSError):
            return "ACK_UNCONFIRMED"


def _prompt(prompt, limit):
    fd = sys.stdin.fileno()
    before = termios.tcgetattr(fd)
    abi.require(before[3] & termios.ICANON, "PRIVATE_TERMINAL_REQUIRED")
    protected = before.copy()
    protected[3] &= ~termios.ECHO
    try:
        # Drop typeahead before each separate gesture, including pasted consent.
        termios.tcsetattr(fd, termios.TCSAFLUSH, protected)
        print(prompt, end="", flush=True)
        line = os.read(fd, limit + 1)
        abi.require(line.endswith(b"\n"), "TRUNCATED_INPUT")
        return line[:-1]
    finally:
        termios.tcsetattr(fd, termios.TCSAFLUSH, before)
        print(flush=True)


def main():
    try:
        abi.require(len(sys.argv) == 2 and os.geteuid() != 0 and sys.stdin.isatty()
                    and sys.stdout.isatty(), "PRIVATE_TERMINAL_REQUIRED")
        raw = _prompt("Isolated lab. Paste only the three-field JSON reference: ", 512)

        def ask(prompt):
            return _prompt(prompt, 128).decode("ascii")

        result = decide(Path(sys.argv[1]), raw, ask)
        print(result)
        return 0 if result == "OWNER_APPROVED" else 2
    except OwnerRejected as exc:
        print("OWNER_" + str(exc), file=sys.stderr)
        return 2
    except (ValueError, OSError, KeyboardInterrupt, EOFError, termios.error):
        print("APPROVAL_UNCONFIRMED", file=sys.stderr)
        return 3


if __name__ == "__main__":
    raise SystemExit(main())
