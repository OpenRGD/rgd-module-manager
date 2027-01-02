"""Lifecycle's local on-demand CLI operation for a D.4G installation.

One exact execution requires its own policy and a fresh terminal decision.
The existing lifecycle stream records intent, possible dispatch and outcome.
"""
from contextlib import contextmanager
import os
from pathlib import Path
import re
import time
from uuid import uuid4

from proposal import digest, encode_proposal as encode, parse

from . import cli_sandbox as sandbox, installation as inst, wheel_review
from .jobs import need, valid_id
from .lifecycle import ACTIVE, LIMIT
from .operations import TTL

POLICY = "openrgd.local-cli-execution-policy.v0.1-candidate"
PLAN = "openrgd.local-cli-execution-plan.v0.1-candidate"
RESULT = "openrgd.local-cli-execution-result.v0.1-candidate"
COMMAND_POLICY = "openrgd.local-cli-execution-policy.v0.2-candidate"
COMMAND_PLAN = "openrgd.local-cli-execution-plan.v0.2-candidate"
COMMAND_RESULT = "openrgd.local-cli-execution-result.v0.2-candidate"
PUBLISHED_PLAN = "openrgd.local-cli-execution-plan.v0.3-candidate"
PUBLISHED_RESULT = "openrgd.local-cli-execution-result.v0.3-candidate"
COMMANDS = "openrgd.published-cli-commands.v0.1-candidate"
EFFECTS = dict(activation="HOLD", auto_start=False, auto_retry=False,
               actuation_enabled=False, grants_authority=False)
FIELDS = ("schema_version", "operator_uid", "job_id", "prefix_sha256", "receipt_sha256",
          "expected_stdout_sha256", "argv", "not_before", "expires_at", "revoked", "grants_authority")
FAILURES = {"BOOT_FAILED", "DISPATCH_DENIED", "STDERR", "EXIT_ERROR", "TIMEOUT", "OUTPUT_LIMIT",
            "OUTPUT_REJECTED", "REVOKED", "CONTAINMENT_ERROR", "INTEGRITY_ERROR"}


def _admit(bound, raw, declaration, command_id):
    """Same binding for live admission and historical replay. Time and UID are checked live separately."""
    published = "release_policy_sha256" in bound
    if published:
        need(type(declaration) is bytes and digest(declaration) == bound["profile_sha256"],
             "CLI_PUBLISHED_PROFILE_REQUIRED")
    if declaration is None:
        p = inst.shape(raw, FIELDS, POLICY)
        need(command_id is None and p["argv"] == ["status"], "CLI_EXECUTION_DENIED")
        selection, limits = dict(schema_version=PLAN, argv=["status"]), {}
    else:
        from . import cli_profile

        need(len(raw) <= 4096, "CLI_POLICY_SIZE")
        p = inst.shape(raw, (*FIELDS, "command_id", "profile_sha256"), COMMAND_POLICY)
        selection, limits = cli_profile.select(declaration, bound, command_id, p)
        selection["schema_version"] = PUBLISHED_PLAN if published else COMMAND_PLAN
    need(p["job_id"] == bound["job_id"] and p["receipt_sha256"] == bound["receipt_sha256"]
         and p["prefix_sha256"] == bound["prefix_sha256"] and inst.sha_ok(p["expected_stdout_sha256"])
         and type(p["operator_uid"]) is int and p["operator_uid"] > 0
         and type(p["not_before"]) is type(p["expires_at"]) is int
         and 0 < p["not_before"] < p["expires_at"] <= 9999999999 and p["revoked"] is False,
         "CLI_EXECUTION_DENIED")
    selection.update(policy_sha256=digest(raw), operator_uid=p["operator_uid"],
                     expected_stdout_sha256=p["expected_stdout_sha256"])
    return p, selection, limits


def _bound(job, state):
    need(state["state"] == "SUCCEEDED", "CLI_INSTALLATION_REQUIRED")
    install = parse(job["plan_raw"])
    need(install["schema_version"] in inst.CLI_WHEEL_PLANS and install["mode"] == inst.WHEEL_MODE,
         "CLI_WHEEL_REQUIRED")
    entry = install["entry_point"]
    need(entry["group"] == "console_scripts" and entry["execution"] == {
        "execution_form": "interpreted_module", "activation_mode": "on_demand"}
        and re.fullmatch(r"[a-zA-Z_]\w*(?:\.[a-zA-Z_]\w*)+:main", entry["target"], re.ASCII),
        "CLI_ENTRY_POINT")
    pins = {}
    if install["schema_version"] == inst.PROFILED_WHEEL_PLAN:
        pins = {k: install[k] for k in wheel_review.PROFILE_PINS}
    return dict(**pins, job_id=job["job_id"], installation_plan_sha256=job["plan_sha256"],
                receipt_sha256=digest(state["receipt_raw"]),
                **{k: install[k] for k in ("module_id", "module_version", "prefix_sha256", "host_id",
                    "publication_receipt_sha256", "artifact_sha256", "admission_sha256", "inventory_sha256",
                    "entry_point", "extension_sha256", "target", "interpreter_sha256", "lock_sha256")})


def _outcome(code, output=None):
    return dict(outcome=code, stdout_sha256=None if output is None else digest(output),
                stdout_bytes=0 if output is None else len(output))


def audit_event(event, jobs, states, runs, seen):
    """Validate the append-only chain even when the policy and catalog are gone."""
    rid, kind = event["run_id"], event["kind"]
    valid_id(rid)
    row = parse(event["policy_raw"])
    key = ("cli", rid)
    previous = runs.get(key)
    need(type(row) is dict and encode(row) == event["policy_raw"] and type(row.get("plan")) is dict,
         "CLI_HISTORY")
    plan = row["plan"]
    declared = plan.get("schema_version") in (COMMAND_PLAN, PUBLISHED_PLAN)
    fields = {"plan", "approved_at", "result"}
    if declared and kind == "CLI_INTENT":
        fields.update(("profile_json", "policy_json"))
    need(set(row) == fields, "CLI_HISTORY")
    if kind == "CLI_INTENT":
        need(rid not in seen and not any(e["kind"] in ACTIVE for e in runs.values())
             and plan["run_id"] == rid and (declared or plan["schema_version"] == PLAN)
             and row["result"] is None,
             "CLI_INTENT_CONFLICT")
        jid = plan["job_id"]
        need(jid in jobs, "CLI_HISTORY")
        bindings = dict(**_bound(jobs[jid], states[jid]), **EFFECTS)
        need(("release_policy_sha256" in bindings) == (plan["schema_version"] == PUBLISHED_PLAN),
             "CLI_HISTORY_PROFILE")
        limits = {}
        if declared:
            # Evidence is stored once, at intent. No live input, authority or execution during replay.
            need(type(row["policy_json"]) is type(row["profile_json"]) is str, "CLI_HISTORY")
            policy, selection, limits = _admit(bindings, row["policy_json"].encode(),
                                                row["profile_json"].encode(), plan["command_id"])
            need(policy["not_before"] <= plan["issued_at"] and plan["expires_at"] <= policy["expires_at"],
                 "CLI_HISTORY_WINDOW")
            bindings.update(selection)
        else:
            bindings["argv"] = ["status"]
        hashes = {"policy_sha256", "config_sha256", "expected_stdout_sha256", "published_sha256",
                  "timestamp_sha256"}
        fields = {"service_instance_id", "operator_uid", "sandbox", "issued_at", "expires_at",
                  "schema_version", "run_id"}
        valid_id(plan["service_instance_id"])
        need(set(plan) == set(bindings) | hashes | fields
             and all(encode(plan[k]) == encode(v) for k, v in bindings.items())
             and type(plan["operator_uid"]) is int and plan["operator_uid"] > 0
             and type(row["approved_at"]) is type(plan["issued_at"]) is type(plan["expires_at"]) is int
             and 0 < plan["issued_at"] <= row["approved_at"] < plan["expires_at"] <= plan["issued_at"] + TTL
             and all(inst.sha_ok(plan[k]) for k in hashes)
             and sandbox.valid_profile(plan["sandbox"], limits), "CLI_HISTORY")
        seen.add(rid)
    else:
        need(previous is not None and previous["kind"] in ("CLI_INTENT", "CLI_DISPATCH"), "CLI_TRANSITION")
        prior = parse(previous["policy_raw"])
        need(encode(dict(row, result=None)) == encode({k: prior[k] for k in fields}), "CLI_HISTORY")
        dispatched = previous["kind"] == "CLI_DISPATCH"
        if kind == "CLI_DISPATCH":
            need(not dispatched and row["result"] is None, "CLI_TRANSITION")
        else:
            need(kind == "CLI_TERMINAL", "CLI_TRANSITION")
            result = row["result"]
            code = result["outcome"]
            if code == "SUCCEEDED":
                need(dispatched and set(result) == {"outcome", "stdout_sha256", "stdout_bytes"}
                     and result["stdout_sha256"] == plan["expected_stdout_sha256"]
                     and type(result["stdout_bytes"]) is int and 0 < result["stdout_bytes"] <= plan["sandbox"]["output_bytes"],
                     "CLI_OUTCOME")
            else:
                interrupted = "OUTCOME_UNKNOWN" if dispatched else "NOT_DISPATCHED"
                need((code in FAILURES or code == interrupted) and encode(result) == encode(_outcome(code)),
                     "CLI_OUTCOME")
    runs[key] = event


def _event(life, db, rid):
    valid_id(rid)
    _, runs, seq = life._audit(db)
    need(("cli", rid) in runs, "CLI_RUN_NOT_FOUND")
    return runs[("cli", rid)], seq


def status(life, rid):
    with life.journal._db() as db:
        event, _ = _event(life, db, rid)
        row = parse(event["policy_raw"])
        plan = row["plan"]
        command = {}
        version = RESULT
        if plan["schema_version"] in (COMMAND_PLAN, PUBLISHED_PLAN):
            command = {k: plan[k] for k in ("command_id", "profile_sha256", "sandbox")}
            version = COMMAND_RESULT
        if plan["schema_version"] == PUBLISHED_PLAN:
            command["release_policy_sha256"] = plan["release_policy_sha256"]
            version = PUBLISHED_RESULT
        return dict(schema_version=version, job_id=plan["job_id"], run_id=rid,
                    plan_sha256=digest(encode(plan)), receipt_sha256=plan["receipt_sha256"],
                    approved_at=row["approved_at"], phase=event["kind"], result=row["result"],
                    event_sequence=event["seq"], argv=plan["argv"], **command, **EFFECTS)


def reconcile(life, rid):
    """Acquire the original coordinator lock. Refuse recovery while its holder survives."""
    life._owner()
    with life.journal._coordinator(), life.journal._db(True) as db:
        event, seq = _event(life, db, rid)
        if event["kind"] in ACTIVE:
            code = "OUTCOME_UNKNOWN" if event["kind"] == "CLI_DISPATCH" else "NOT_DISPATCHED"
            row = dict(parse(event["policy_raw"]), result=_outcome(code))
            life._append(db, seq, "CLI_TERMINAL", encode(row), rid)
    return status(life, rid)


def _integrity(engine, job, state, source):
    install = parse(job["plan_raw"])
    receipt = engine.wheel_receipt(job["plan_raw"])
    need(encode(receipt) == state["receipt_raw"]
         and digest(os.fsencode(source.interpreter)) == install["interpreter_path_sha256"]
         and os.confstr("CS_GNU_LIBC_VERSION") == install["observed_libc"], "CLI_INTEGRITY")


@contextmanager
def _publication(life, jid):
    """Keep the original authenticated catalog pair and writer locks until exit."""
    from . import acquisition, catalog, catalog_store
    source = life.engine._wheel_source
    need(source is not None, "CLI_SOURCE_REQUIRED")
    root = catalog_store.private(life.engine.root)
    with life.journal._coordinator() as lease, catalog.provision(root, source.config) as context, \
            inst.writer_lock(root):
        with life.journal._db() as db:
            journal = life.journal._audit(db)
            jobs, states, _ = journal
            _, runs, seq = life._audit(db, journal=journal)
            need(seq + 3 <= LIMIT and not any(e["kind"] in ACTIVE for e in runs.values()), "CLI_BUSY_OR_LIMIT")
            need(jid in jobs and all(e["state"] not in ("QUEUED", "RUNNING", "RECOVERY_REQUIRED")
                                     for e in states.values()), "CLI_JOB_CONFLICT")
            job, state = jobs[jid], states[jid]
            bound = _bound(job, state)
        install = parse(job["plan_raw"])
        config = acquisition._input(source.config)
        lock, request = acquisition._input(source.lock), acquisition._input(source.request)
        need(digest(lock) == install["lock_sha256"] and request == job["request_raw"], "CLI_INPUT_CHANGED")
        _, selected, receipts = acquisition._selection(context, lock, request)
        key = install["module_id"], install["module_version"]
        need(set(receipts) == {key} and digest(encode(receipts[key])) == install["publication_receipt_sha256"]
             and len(selected) == 1 and digest(encode(next(iter(selected.values())))) == install["admission_sha256"],
             "CLI_PUBLICATION_REQUIRED")
        catalog_data = parse(config)
        session = context["preview_session"]
        need(isinstance(session, catalog.PublishedSession)
             and session.published_sha256 == catalog_data["published_sha256"]
             and session.timestamp_sha256 == catalog_data["timestamp_sha256"]
             and parse(context["host_raw"])["host_id"] == install["host_id"], "CLI_CATALOG_CHANGED")
        bound.update(config_sha256=digest(config), published_sha256=catalog_data["published_sha256"],
                     timestamp_sha256=catalog_data["timestamp_sha256"])
        approval = receipts[key]["approval"]
        published = "release_policy_sha256" in bound
        declaration = policy = None
        python = install["target"]["python"]

        def retained_policy():
            # Only Manager-owned paths derived from already verified digests.
            directory = catalog_store.private(root / acquisition.DIRECTORY)
            for name in (install["lock_sha256"][7:], install["artifact_sha256"][7:], "runtime"):
                directory = catalog_store.private(directory / name)
            return catalog_store.read_file(directory / "release-policy.json")

        if published:
            from cli_runtime_profile import resolve

            policy = retained_policy()
            _, declaration = resolve(policy, approval, next(iter(selected.values())),
                                     install["owner_policy_sha256"], python, install["evidence_sha256"])
            need(declaration is not None and digest(declaration) == bound["profile_sha256"]
                 and digest(policy) == bound["release_policy_sha256"], "CLI_PUBLISHED_PROFILE_REQUIRED")
        else:
            # Even a legacy plan must match an unprofiled publication.
            from target_evidence import release_policy

            original = release_policy(install["owner_policy_sha256"], install["admission_sha256"],
                                      {python: install["evidence_sha256"]})
            need(digest(original) == approval["release_policy_sha256"], "CLI_PUBLICATION_REQUIRED")

        def verify():
            _integrity(life.engine, job, state, source)

        def live():
            return (context["preview_valid"]() and (not published or retained_policy() == policy)
                    and acquisition._input(source.config) == config
                    and acquisition._input(source.lock) == lock and acquisition._input(source.request) == request)

        verify()
        acquisition._fresh(context)
        site = root / "modules" / key[0] / key[1] / install["site"]
        yield bound, declaration, (source.interpreter, site, install["entry_point"], python, lease), live, verify


def commands(life, jid):
    """Review the authenticated offer without creating an approval or execution plan."""
    from .cli_profile import inspect

    life._owner()
    valid_id(jid)
    with _publication(life, jid) as (bound, declaration, _, live, _):
        need(declaration is not None, "CLI_PUBLISHED_PROFILE_REQUIRED")
        offer = inspect(declaration)
        need(live(), "CLI_SCOPE_CHANGED")
        return dict(schema_version=COMMANDS, job_id=jid, receipt_sha256=bound["receipt_sha256"],
                    publication_receipt_sha256=bound["publication_receipt_sha256"],
                    release_policy_sha256=bound["release_policy_sha256"], profile=offer, **EFFECTS)


@contextmanager
def _current(life, jid, policy_path, profile_path, command_id):
    from . import acquisition

    with _publication(life, jid) as (bound, declaration, args, current, integrity):
        if declaration is not None:
            need(profile_path is None and command_id is not None, "CLI_PUBLISHED_PROFILE_REQUIRED")
        else:
            need((profile_path is None) == (command_id is None), "CLI_PROFILE_REQUIRED")
            if profile_path is not None:
                declaration = acquisition._input(profile_path)
        raw = acquisition._input(policy_path)
        grant, selection, limits = _admit(bound, raw, declaration, command_id)
        wheel_review.active(grant)
        evidence = {} if declaration is None else dict(profile_json=declaration.decode(), policy_json=raw.decode())
        bound.update(**selection, sandbox=sandbox.profile(limits))

        def live():
            return (current() and acquisition._input(policy_path) == raw
                    and (profile_path is None or acquisition._input(profile_path) == declaration))

        def verify():
            integrity()
            need(sandbox.profile(limits) == bound["sandbox"], "CLI_HOST_CHANGED")

        yield bound, grant, args, live, verify, evidence


def prepare(life, jid, path, profile, command_id):
    life._owner()
    life._cli_review = None
    valid_id(jid)
    inputs = (Path(path), None if profile is None else Path(profile), command_id)
    with _current(life, jid, *inputs) as (bound, grant, _, live, _, _):
        need(live(), "CLI_SCOPE_CHANGED")
        now, tick = wheel_review.active(grant), time.monotonic()
        plan = dict(**bound, **EFFECTS, service_instance_id=life.engine._instance,
                    run_id=uuid4().hex, issued_at=int(now), expires_at=min(grant["expires_at"], int(now) + TTL))
        raw = encode(plan)
        life._cli_review = (raw, inputs, now, tick)
        return raw


def _append(life, kind, row):
    with life.journal._db(True) as db:
        _, _, seq = life._audit(db)
        life._append(db, seq, kind, encode(row), row["plan"]["run_id"])


def run(life, raw):
    life._owner()
    review, life._cli_review = life._cli_review, None
    need(review is not None and type(raw) is bytes and raw == review[0], "CLI_REVIEW_REQUIRED")
    _, inputs, start, tick = review
    plan = parse(raw)
    rid = plan["run_id"]
    last, previous = start, tick

    def current():
        nonlocal last, previous
        now, elapsed = time.time(), time.monotonic()
        ok = (last <= now < plan["expires_at"] and previous <= elapsed
              and start + (elapsed - tick) < plan["expires_at"])
        last, previous = now, elapsed
        return ok

    need(current(), "CLI_EXPIRED")
    wheel_review.terminal_consent(plan, "Run this installed CLI once. No enable, service or automatic retry.",
                                  "RUN " + rid + " " + digest(raw), "CLI_APPROVAL_REQUIRED")
    need(current(), "CLI_EXPIRED")
    row = dict(plan=plan, approved_at=int(last), result=None)
    with _current(life, plan["job_id"], *inputs) as (bound, _, args, live, verify, evidence):
        need(all(encode(plan[k]) == encode(v) for k, v in bound.items()) and live() and current(),
             "CLI_REVIEW_CHANGED")
        _append(life, "CLI_INTENT", dict(row, **evidence))

        def check():
            try:
                return current() and live() and current()
            except (OSError, ValueError):
                return False

        def dispatch():
            verify()
            need(check(), "CLI_REVOKED")
            _append(life, "CLI_DISPATCH", row)

        payload = None
        try:
            code, output = sandbox.supervise(*args, check, dispatch, argv=tuple(bound["argv"]),
                                              limits=bound["sandbox"])
        except (OSError, ValueError, TimeoutError):
            code = "CONTAINMENT_ERROR"
        if code == "EXITED":
            try:
                verify()
                need(check(), "CLI_REVOKED")
            except (OSError, ValueError):
                code = "INTEGRITY_ERROR"
            else:
                code = "OUTPUT_REJECTED"
                if digest(output) == plan["expected_stdout_sha256"]:
                    try:
                        decoded = parse(output)
                        if type(decoded) is dict:
                            payload, code = decoded, "SUCCEEDED"
                    except ValueError:
                        pass
        result = _outcome(code, output if payload is not None else None)
        _append(life, "CLI_TERMINAL", dict(row, result=result))
    return status(life, rid), payload
