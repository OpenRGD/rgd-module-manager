"""Owner-side, one-target Calibration install session. No operator secrets in jobs."""
from __future__ import annotations

from contextlib import contextmanager, nullcontext
from dataclasses import dataclass
import fcntl
import os
import stat
import threading
import time
from uuid import uuid4

from proposal import digest, encode_proposal, parse
from . import installation as inst
from .discovery import discover_legacy
from .jobs import JobError, JobJournal
from .legacy import LegacyReader
from .lifecycle import Lifecycle
from .operation_contract import (CAL, RELEASE, COMMIT, DESCRIPTOR, PROFILE, METHODS, ERRORS, Rejected,
                                 check, decode, require, response)

TTL = 300
MAX_REVIEWS = 32


def private(path):
    root = inst.trusted_prefix(path)
    require(stat.S_IMODE(root.lstat().st_mode) == 0o700, "DENIED")
    return root


def read_private(path):
    s = path.lstat()
    require(stat.S_ISREG(s.st_mode) and s.st_uid == os.geteuid() and s.st_nlink == 1
            and stat.S_IMODE(s.st_mode) in (0o400, 0o600) and 0 < s.st_size <= 65536, "DENIED")
    return path.read_bytes()


def _identity(path):
    s = path.lstat()
    return s.st_dev, s.st_ino, s.st_uid, s.st_mode


@dataclass
class Review:
    value: dict
    raw: bytes
    deadline: float
    state: str = "PENDING"
    approved_at: int | None = None
    binding: str | None = None  # private to this owner, never part of Decision

    def result(self):
        return dict(review=self.value, review_sha256=digest(encode_proposal(self.value)), state=self.state)

    def verify(self, params):
        require(params["plan_sha256"] == self.value["plan_sha256"] and
                params["review_sha256"] == self.result()["review_sha256"], "PLAN_CHANGED")


@contextmanager
def custody(prefix):
    """Single service, plus normal job/install locking for every transaction."""
    root = private(prefix)
    path = root / ".rgd-manager-operations.lock"
    fd = os.open(path, os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK, 0o600)
    try:
        s = os.fstat(fd)
        require(stat.S_ISREG(s.st_mode) and s.st_nlink == 1 and s.st_uid == os.geteuid()
                and not s.st_mode & 0o077, "DENIED")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise Rejected("BUSY") from exc
        yield root
    finally:
        os.close(fd)


class Operations:
    """Called serially by the authenticated listener. One explicit worker at most."""

    def __init__(self, root, config, pins, *, admission=None):
        self._admission = admission
        self.root, self.config = private(root), private(config)
        require(not self.root.is_relative_to(self.config) and not self.config.is_relative_to(self.root), "DENIED")
        self.engine = inst.InstallationEngine(root, isolated_stage=True)
        self.journal = JobJournal(self.engine)
        with self.journal._coordinator(), inst.writer_lock(root):
            self.journal.require_quiescent()
            self.lifecycle = Lifecycle(self.journal)
        self.reader = LegacyReader(root, backend=self.engine._backend)
        self.instance = uuid4().hex
        self.grant_raw = read_private(self.config / "grant.json")
        self.grant = g = decode("Grant", self.grant_raw)
        self.policy = read_private(self.config / "policy.json")
        policy, allowed = inst.policy_from_bytes(self.policy)
        require(policy["prefix_sha256"] == g["prefix_sha256"] == inst.prefix_digest(root)
                and set(allowed) == {(CAL, RELEASE)} and allowed[CAL, RELEASE]["descriptor_sha256"] == DESCRIPTOR
                and set(g["modes"]) <= set(allowed[CAL, RELEASE]["modes"])
                and ("build" not in g["modes"] or policy["allow_build_scripts"]), "DENIED")
        require(g["operator"]["certificate_sha256"] == pins["operator"] != pins["console"]
                and g["console"]["certificate_sha256"] == pins["console"]
                and (g["operator"]["issuer"], g["operator"]["subject"]) !=
                    (g["console"]["issuer"], g["console"]["subject"]), "DENIED")
        self.scope = digest(encode_proposal({key: g[key] for key in
                            ("target_id", "prefix_sha256", "operator", "console")}))
        self.grant_sha = digest(self.grant_raw)
        self.paths = [root, self.journal.path, root / ".rgd-manager-operations.lock",
                      root / ".rgd-manager-install.lock", root / ".rgd-manager-jobs.lock"]
        self.files = [_identity(p) for p in self.paths]
        self.trust = self._trust_snapshot()
        self.started = (time.time(), time.monotonic())
        self.reviews = {}
        self.thread = None
        self._active()
        # The isolated extension may only start on a fresh journal or on
        # matching history. Never silently reopen protected jobs as v0.1 lab.
        with self.journal._db() as db:
            bound = db.execute("SELECT 1 FROM sqlite_master WHERE type='table' "
                               "AND name='operation_bindings'").fetchone()
            if bound:
                require(admission is not None, "DENIED")
                admission.history(self, db)
            elif admission is not None:
                require(not db.execute("SELECT 1 FROM jobs LIMIT 1").fetchone(), "DENIED")
        if admission is not None:
            admission.access(self)

    def _trust_snapshot(self):
        names = ("grant.json", "policy.json", "console.pem", "operator.pem", "cert.pem", "ca.pem", "key.pem")
        return [(s.st_dev, s.st_ino, s.st_ctime_ns) for s in
                ((self.config / name).lstat() for name in names)]

    def _active(self):
        now, elapsed = time.time(), time.monotonic() - self.started[1]
        g = self.grant
        require(not g["revoked"] and g["not_before"] <= now < g["expires_at"]
                and now >= self.started[0] + elapsed - 1
                and self.started[0] + elapsed < g["expires_at"], "DENIED")
        require(self.trust == self._trust_snapshot() and self.files == [_identity(p) for p in self.paths]
                and private(self.root) == self.root
                and private(self.config) == self.config and read_private(self.config / "grant.json") == self.grant_raw
                and read_private(self.config / "policy.json") == self.policy, "SCOPE_CHANGED")
        return int(now)

    def _methods(self, role):
        permitted = {name for name, (roles, _, _) in METHODS.items() if role in roles}
        for action in ("cancel", "reconcile"):
            if not self.grant["allow_" + action]:
                permitted.discard("jobs." + action)
        return sorted(permitted)

    def _source(self):
        return discover_legacy(self.reader)["source_sha256"]

    def _snapshot(self, jid):
        row = self.journal.operation(jid)
        require(row is not None, "NOT_FOUND")
        job, receipt, submission, execution = row
        require(submission is not None and job["mode"] in self.grant["modes"]
                and (job["module_id"], job["module_version"]) == (CAL, RELEASE), "DENIED")
        require((execution is None) == (job["state"] in ("QUEUED", "CANCELLED")), "DENIED")
        for raw in (submission, execution):
            if raw is not None:
                proof = decode("Proof", raw)
                require(proof["scope_sha256"] == self.scope and proof["job_id"] == jid
                        and proof["plan_sha256"] == job["plan_sha256"]
                        and proof["build_scripts"] == (job["mode"] == "build"), "DENIED")
        return job, receipt, parse(submission)

    def _plan(self, raw, source):
        try:
            data = inst.request_from_bytes(raw)
        except inst.InstallError as exc:
            raise Rejected("DENIED") from exc
        require((data["module_id"], data["module_version"]) == (CAL, RELEASE)
                and data["mode"] in self.grant["modes"], "DENIED")
        require(self._source() == source, "SOURCE_CHANGED")
        life = self.lifecycle.status(CAL, RELEASE, probe=False)
        require(life["installation"] == "absent" and life["integrity"] == "unknown"
                and life["activation"] == "disabled" and life["execution"] == "unknown"
                and not life["recovery_required"], "PLAN_CHANGED")
        parent = self.root / "modules" / CAL
        if parent.exists():
            require(not any(p.name.startswith(inst.STAGE_PREFIX) for p in parent.iterdir()), "PLAN_CHANGED")
        plan = self.engine.prepare(policy_raw=self.policy, request_raw=raw)
        checked = decode("Plan", plan)
        require(checked["source_commit"] == COMMIT and encode_proposal(checked) == plan, "PLAN_CHANGED")
        return plan

    def _refresh(self, review):
        if review.state in ("PENDING", "APPROVED") and (
                time.time() >= review.value["expires_at"] or time.monotonic() >= review.deadline):
            review.state = "EXPIRED"
        return review

    def _admit(self, phase, item, db=None):
        """Optional owner-local restriction. No request can select it or supply evidence."""
        if self._admission is None:
            return nullcontext()
        return self._admission.guard(self, phase, item, db)

    def _prepare(self, params):
        jid, source = params["job_id"], params["source_sha256"]
        raw = params["request_utf8"].encode()
        with self.journal._coordinator(), inst.writer_lock(self.root):
            plan = self._plan(raw, source)
            if self.journal.operation(jid):
                job, _, _ = self._snapshot(jid)
                require(job["state"] == "QUEUED" and job["plan_sha256"] == digest(plan), "CONFLICT")
            elif any(r["plan_sha256"] == digest(plan) for r in self.journal.list()):
                raise Rejected("CONFLICT")
        for key, item in list(self.reviews.items()):
            if self._refresh(item).state in ("EXPIRED", "REVOKED", "CONSUMED"):
                del self.reviews[key]
        if jid in self.reviews:
            existing = self.reviews[jid]
            require(existing.raw == raw and existing.value["plan_sha256"] == digest(plan)
                    and existing.value["source_sha256"] == source, "CONFLICT")
            with self._admit("prepare", existing):
                return existing.result()
        require(len(self.reviews) < MAX_REVIEWS, "BUSY")
        value = dict(job_id=jid, review_id=uuid4().hex, service_instance_id=self.instance,
                     target_id=self.grant["target_id"], scope_sha256=self.scope, grant_sha256=self.grant_sha,
                     source_sha256=source, plan=parse(plan), plan_sha256=digest(plan),
                     expires_at=min(self._active() + TTL, self.grant["expires_at"]))
        item = Review(value, raw, time.monotonic() + TTL)
        with self._admit("prepare", item):
            self.reviews[jid] = item
            return item.result()

    def _proof(self, review):
        self._active()
        state = self._refresh(review).state
        require(state != "EXPIRED", "APPROVAL_EXPIRED")
        require(state != "REVOKED", "REVOKED")
        require(state == "APPROVED", "APPROVAL_REQUIRED")
        v = review.value
        with inst.writer_lock(self.root):
            require(digest(self._plan(review.raw, v["source_sha256"])) == v["plan_sha256"], "PLAN_CHANGED")
        proof = {k: v[k] for k in ("job_id", "plan_sha256", "target_id", "service_instance_id", "review_id",
                                    "scope_sha256", "grant_sha256", "source_sha256", "expires_at")}
        proof.update(review_sha256=review.result()["review_sha256"], approved_at=review.approved_at,
                     build_scripts=v["plan"]["mode"] == "build")
        require(review.approved_at <= self._active() < v["expires_at"]
                and time.monotonic() < review.deadline, "APPROVAL_EXPIRED")
        return encode_proposal(check("Proof", proof))

    def _run(self, review, args):
        # Wait only for durable RUNNING, never for Git or Cargo. The journal
        # remains authoritative on timeout, disconnect or an uncertain commit.
        require(not self.busy(), "BUSY")
        started, ready, errors = threading.Event(), threading.Event(), []

        def admitted():
            review.state = "CONSUMED"
            started.set()
            ready.set()

        def run():
            try:
                self.journal.run(review.value["job_id"], on_running=admitted, **args)
            except Exception as exc:
                errors.append(exc)
            finally:
                ready.set()

        self.thread = threading.Thread(target=run, name="manager-install", daemon=False)
        self.thread.start()
        require(ready.wait(5), "OUTCOME_UNKNOWN")
        if not started.is_set():
            if errors and isinstance(errors[0], (Rejected, JobError, inst.InstallError)):
                raise errors[0]
            raise Rejected("OUTCOME_UNKNOWN")
        return self._snapshot(review.value["job_id"])[0]

    def busy(self):
        return self.thread is not None and self.thread.is_alive()

    def close(self):
        if self.thread is not None:
            self.thread.join()

    def _dispatch(self, role, q):
        self._active()
        require(q["target_id"] == self.grant["target_id"], "DENIED")
        require(q["service_instance_id"] == self.instance, "INSTANCE_CHANGED")
        method, p = q["method"], q["params"]
        require(method in self._methods(role), "DENIED")
        if self._admission is not None:
            self._admission.access(self)
        if method == "operations.describe":
            return dict(profile=PROFILE, role=role, module_id=CAL, module_version=RELEASE,
                        methods=self._methods(role), modes=self.grant["modes"], prefix_sha256=self.grant["prefix_sha256"],
                        descriptor_sha256=DESCRIPTOR, source_sha256=self._source(), scope_sha256=self.scope,
                        grant_sha256=self.grant_sha, expires_at=self.grant["expires_at"], approval_seconds=TTL,
                        auto_retry=False, auto_start=False, grants_authority=False)
        jid = p["job_id"]
        if method in ("jobs.get", "jobs.receipt", "jobs.cancel", "jobs.reconcile"):
            job, receipt, _ = self._snapshot(jid)
            if method == "jobs.get":
                return job
            require(job["plan_sha256"] == p["plan_sha256"], "PLAN_CHANGED")
            if method == "jobs.receipt":
                require(receipt is not None and digest(receipt) == job["receipt_sha256"], "NO_RECEIPT")
                return dict(job_id=jid, receipt_sha256=digest(receipt), receipt=parse(receipt))
            require(not self.busy(), "BUSY")
            with self._admission.control(self) if self._admission is not None else nullcontext():
                if method == "jobs.cancel":
                    require(job["state"] == "QUEUED", "NOT_QUEUED")
                    result = self.journal.cancel(jid)
                    self.reviews.pop(jid, None)
                    return result
                require(job["state"] in ("RUNNING", "RECOVERY_REQUIRED"), "CONFLICT")
                return self.journal.reconcile(jid)
        if method == "jobs.submit" and self.journal.operation(jid):
            # A duplicate never issues new authority or another invocation.
            job, _, proof = self._snapshot(jid)
            require(all(proof[k] == p[k] for k in p) and proof["service_instance_id"] == self.instance, "CONFLICT")
            return job
        if self.busy() and method != "install.review":
            raise Rejected("CONFLICT" if method == "jobs.run" else "BUSY")
        if method == "install.prepare":
            return self._prepare(p)
        require(jid in self.reviews, "NOT_FOUND")
        item = self._refresh(self.reviews[jid])
        if method == "install.review":
            return item.result()
        item.verify(p)
        require(item.state != "CONSUMED", "CONFLICT")
        if method == "install.revoke":
            with self._admission.control(self) if self._admission is not None else nullcontext():
                require(item.state in ("PENDING", "APPROVED"), "CONFLICT")
                item.state = "REVOKED"
                return item.result()
        if method == "install.approve":
            require(item.state == "PENDING", "CONFLICT")
            require(p["confirm_build_scripts"] == (item.value["plan"]["mode"] == "build"), "BUILD_CONSENT")
            require(digest(self._plan(item.raw, item.value["source_sha256"])) == p["plan_sha256"], "PLAN_CHANGED")
            with self._admit("approve", item):
                item.approved_at = self._active()
                require(self._refresh(item).state == "PENDING", "APPROVAL_EXPIRED")
                item.state = "APPROVED"
                return item.result()
        self._proof(item)
        plan = encode_proposal(item.value["plan"])
        args = dict(policy_raw=self.policy, request_raw=item.raw, confirmation=inst.approval_phrase(plan),
                    authorize=lambda: self._proof(item))
        if self._admission is not None:
            phase = "submit" if method == "jobs.submit" else "run"
            args["commit_guard"] = lambda db: self._admit(phase, item, db)
        if method == "jobs.submit":
            return self.journal.submit(job_id=jid, plan_raw=plan, **args)
        require(method == "jobs.run", "DENIED")
        job, _, _ = self._snapshot(jid)
        require(job["state"] == "QUEUED" and job["plan_sha256"] == p["plan_sha256"], "NOT_QUEUED")
        return self._run(item, args)

    def handle(self, role, raw):
        q = decode("Request", raw)
        try:
            return response(raw, self._dispatch(role, q))
        except Rejected as exc:
            code = str(exc) if str(exc) in ERRORS else "UNAVAILABLE"
        except (JobError, inst.InstallError) as exc:
            code = {"JOB_BUSY": "BUSY", "JOB_ACTIVE": "BUSY", "INSTALL_BUSY": "BUSY",
                    "JOB_NOT_QUEUED": "NOT_QUEUED", "JOB_IDEMPOTENCY_CONFLICT": "CONFLICT",
                    "JOB_PLAN_ALREADY_RECORDED": "CONFLICT", "JOB_APPROVAL_MISMATCH": "PLAN_CHANGED",
                    "JOB_PLAN_CHANGED": "PLAN_CHANGED", "JOB_JOURNAL_STORAGE_FAILURE": "OUTCOME_UNKNOWN"
                    }.get(str(exc), "UNAVAILABLE")
        except Exception:
            # Never return a path, server exception, approval proof or subprocess output.
            code = "UNAVAILABLE"
        return response(raw, error=code)
