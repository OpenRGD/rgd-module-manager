"""Disposable acceptance only. Real Git/optional Cargo, no launch. Synthetic operator."""
from pathlib import Path
import sys
import time
from uuid import uuid4

from accept_install import expect
from fixture import Fixture, provision_terminal
from operation_lab import draft, reference
from proposal import digest, encode_proposal, parse
from rgd_module_manager.operation_contract import CAL, RELEASE, COMMIT
from terminal import decide


def confirm_fixture(f, request, jid):
    decision = f.console.prepare(request, jid)
    ref = reference(decision)
    provision_terminal(f, jid)
    replies = iter(["CONFIRM " + ref["review_sha256"], "BUILD"])
    outcome = decide(f.path / "operator", encode_proposal(ref), lambda prompt: next(replies))
    expect(outcome == "OWNER_APPROVED", "APPROVAL_MISSING")
    return ref


def qualify(mode, directory=None):
    expect(mode in ("source_only", "build"), "MODE")
    raw = draft(mode) if directory is None else (directory / (mode + ".json")).read_bytes()
    expect(raw == draft(mode), "REQUEST_DRIFT")
    # Keep one job across the queued restart and two historical restarts.
    f = Fixture()
    jid = uuid4().hex
    key = dict(job_id=jid)
    with f.temp:
        with f.session():
            desc = f.console.invoke("operations.describe", {})
            if directory is not None:
                expect(desc["source_sha256"] == (directory / "source.sha256").read_text(), "CATALOG")
            first = confirm_fixture(f, raw, jid)
            expect(not f.journal.list(), "EARLY_JOB")
            queued = f.console.invoke("jobs.submit", first)
            expect(queued["state"] == "QUEUED" and not (f.journal.root / "modules").exists(), "QUEUED")
            initial = f.owner.instance
        with f.session():
            expect(initial != f.owner.instance and f.console.invoke("jobs.get", key) == queued, "RESTORE")
            expect(f.console.send("jobs.run", first)["error"] == "NOT_FOUND", "STALE_RUN")
            fresh = confirm_fixture(f, raw, jid)
            expect(fresh["plan_sha256"] == first["plan_sha256"]
                   and fresh["review_sha256"] != first["review_sha256"], "FRESH_REVIEW")
            f.console.invoke("jobs.run", fresh)
            end = time.monotonic() + 620
            while f.owner.busy() and time.monotonic() < end:
                time.sleep(0.25)
            expect(not f.owner.busy(), "WORKER_TIMEOUT")
            job = f.console.invoke("jobs.get", key)
            expect(job["state"] == "SUCCEEDED", "WORKER_" + job["state"])
        for _ in range(2):
            with f.session():
                expect(f.operator.send("install.review", key)["error"] == "NOT_FOUND", "STALE_REVIEW")
                expect(f.console.invoke("jobs.get", key) == job, "JOB_DRIFT")
                result = f.console.invoke("jobs.receipt", dict(**key, plan_sha256=first["plan_sha256"]))
                receipt = result["receipt"]
                expect(receipt == f.journal.engine.receipt(CAL, RELEASE)
                       and result["receipt_sha256"] == job["receipt_sha256"] == digest(encode_proposal(receipt))
                       and receipt["mode"] == mode and receipt["source_commit"] == COMMIT
                       and not any(receipt[k] for k in ("grants_authority", "runtime_evaluated", "actuation_enabled")),
                       "RECEIPT")
                life = f.owner.lifecycle.status(CAL, RELEASE, probe=False)
                expect(life["activation"] == "disabled" and not life["auto_start"]
                       and life["execution"] == "unknown" and life["integrity"] == "verified_local", "LIFECYCLE")
        _, _, before, after = f.journal.operation(jid)
        expect(len(f.journal.list()) == 1 and parse(before)["review_sha256"] == first["review_sha256"]
               and parse(after)["review_sha256"] == fresh["review_sha256"], "PROOF")
    print("PRINCIPAL_LAB_PASS", mode, COMMIT, "queued_restart=1 history_restarts=2 jobs=1 activation=disabled")


if __name__ == "__main__":
    qualify(sys.argv[1], Path(sys.argv[2]) if len(sys.argv) > 2 else None)
