"""Real owner process, exact consumer export and isolated Git/Cargo worker. No binary launch."""
from contextlib import contextmanager
import json
import os
from pathlib import Path
import select
import signal
import socket
import subprocess
import sys
import tempfile
import time
from uuid import uuid4

from proposal import digest, encode_proposal
from rgd_module_manager import installation as inst
from rgd_module_manager.lifecycle import Lifecycle
from rgd_module_manager.operation_contract import CAL, RELEASE, COMMIT
from rgd_module_manager.operation_transport import main
from operation_lab import Peer, provision, reference


def expect(ok, name):
    if not ok:
        raise RuntimeError(name)


@contextmanager
def process(root, *, crash=False, port=None):
    if port is None:
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            port = sock.getsockname()[1]
    command = [sys.executable, "-B", "-m", "rgd_module_manager.operation_transport"]
    if crash:
        command = [sys.executable, "-B", __file__, "--crash-owner"]
    command += ["--port", str(port), "--identity", str(root / "manager"), "serve",
                "--prefix", str(root / "state")]
    with subprocess.Popen(command, stdout=subprocess.PIPE) as owner:
        try:
            expect(select.select([owner.stdout], [], [], 12)[0], "START_TIMEOUT")
            instance = owner.stdout.readline().strip().decode()
            expect(len(instance) == 32, "OWNER_UNAVAILABLE")
            yield owner, Peer(root, port, instance), Peer(root, port, instance, "operator")
        finally:
            if owner.poll() is None:
                owner.send_signal(signal.SIGINT)
                try:
                    owner.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    owner.kill()
                    owner.wait()
                    raise


def qualify(directory, mode, crash):
    raw = (directory / (mode + ".json")).read_bytes()
    source = (directory / "source.sha256").read_text()
    expect(inst.request_from_bytes(raw)["mode"] == mode, "MODE_CHANGED")
    with tempfile.TemporaryDirectory() as temp:
        root = Path(temp)
        journal = provision(root)
        jid = uuid4().hex
        key = {"job_id": jid}
        with process(root, crash=crash) as (proc, console, operator):
            info = console.invoke("operations.describe", {})
            expect(info["source_sha256"] == source, "READ_SOURCE_CHANGED")
            decision = console.prepare(raw, jid)
            ref = reference(decision)
            exact = {**key, "plan_sha256": ref["plan_sha256"]}
            viewed = operator.invoke("install.review", key)
            expect(viewed == decision, "OPERATOR_REVIEW_DRIFT")
            review = viewed["review"]
            plan = review["plan"]
            expect(plan["request_sha256"] == digest(raw) and plan["source_commit"] == COMMIT
                   and plan["prefix_sha256"] == info["prefix_sha256"]
                   and review["scope_sha256"] == info["scope_sha256"]
                   and review["source_sha256"] == source and plan["mode"] == mode, "PLAN_DRIFT")
            expect(console.send("jobs.submit", ref)["error"] == "APPROVAL_REQUIRED", "UNAPPROVED")
            operator.invoke("install.approve", {**ref, "confirm_build_scripts": mode == "build"})
            queued = console.invoke("jobs.submit", ref)
            expect(queued["state"] == "QUEUED" and console.invoke("jobs.submit", ref) == queued
                   and not (journal.root / "modules").exists(), "EXPLICIT_RUN_REQUIRED")
            started = console.invoke("jobs.run", ref)
            expect(started["state"] == "RUNNING", "RUNNING_NOT_OBSERVED")
            expect(console.send("jobs.run", ref)["error"] == "CONFLICT", "REPLAY")
            if crash:
                expect(proc.wait(timeout=180) == 73, "CRASH_NOT_REACHED")
                expect(journal.get(jid)["state"] == "RUNNING", "UNCERTAIN_COMMIT_LOST")
            else:
                end = time.monotonic() + 620
                while time.monotonic() < end:
                    status = console.invoke("jobs.get", key)
                    if status["state"] != "RUNNING":
                        break
                    time.sleep(0.5)
                expect(status["state"] == "SUCCEEDED", "WORKER_" + status["state"])
        with process(root, port=console.port) as (_, current, authority):
            expect(current.instance != console.instance, "INSTANCE_REUSE")
            expect(console.send("jobs.run", ref)["error"] == "INSTANCE_CHANGED", "STALE_RUN")
            if crash:
                expect(current.invoke("jobs.get", key)["state"] == "RUNNING", "AUTO_RECOVERY")
                expect(current.send("jobs.receipt", exact)["error"] == "NO_RECEIPT", "EARLY_RECEIPT")
                authority.invoke("jobs.reconcile", exact)
            status = current.invoke("jobs.get", key)
            result = current.invoke("jobs.receipt", exact)
            receipt = result["receipt"]
            expect(status["state"] == "SUCCEEDED" and not status["auto_retry"] and
                   status["receipt_sha256"] == digest(encode_proposal(receipt)) == result["receipt_sha256"]
                   and receipt == journal.engine.receipt(CAL, RELEASE), "RECEIPT_MISMATCH")
            expect(current.send("jobs.run", ref)["status"] == "ERROR", "RESTART_REPLAY")
        with journal._coordinator(), inst.writer_lock(journal.root):
            expect(len(journal.list()) == 1, "DUPLICATE_JOB")
            life = Lifecycle(journal).status(CAL, RELEASE, probe=False)
            expect(life["activation"] == "disabled" and life["execution"] == "unknown"
                   and life["health"] == "unknown" and not life["actuation_enabled"]
                   and life["integrity"] == "verified_local" and not life["auto_start"]
                   and not receipt["runtime_evaluated"], "LIFECYCLE")
            _, _, submission, execution = journal.operation(jid)
            expect(submission == execution and submission is not None, "PROOF")
            print("AUTHORIZED_CAL_PASS", json.dumps(dict(
                mode=mode, crash_after_rename=crash, source_commit=COMMIT,
                request_sha256=digest(raw), plan_sha256=ref["plan_sha256"],
                receipt_sha256=result["receipt_sha256"], binary_sha256=receipt["binary_sha256"],
                state=status["state"], installation=life["installation"], activation=life["activation"],
                execution=life["execution"], health=life["health"], actuation_enabled=life["actuation_enabled"])))


if __name__ == "__main__":
    if sys.argv[1] == "--crash-owner":
        publish = inst.publish_noreplace

        def terminate_after_publication(stage, final):
            publish(stage, final)
            os._exit(73)

        inst.publish_noreplace = terminate_after_publication
        raise SystemExit(main(sys.argv[2:]))
    qualify(Path(sys.argv[1]), sys.argv[2], "--crash" in sys.argv)
