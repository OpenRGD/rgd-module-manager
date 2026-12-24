"""EXT-01C.7 / 0.1.0. Private synthetic owner experiment, excluded from the wheel.

Only narrows an already qualified lab grant. The caller supplies independent
fixture inputs, never a request, browser session, bearer or user assertion.
A positive comparison has *no* operational interpretation.
"""
from __future__ import annotations

from contextlib import contextmanager
from dataclasses import dataclass
import threading
import time

from authorization_candidate.provider_identity import ExpectedIdentity, IdentityDenied, project_current
from principal_binding import PrincipalProjection, ReviewError, claim_shape, compare_claim
from proposal import digest, encode_proposal
from rgd_module_manager.operation_contract import OPERATOR, SERVICE, Rejected, check, decode, require
from rgd_module_manager.operations import read_private

PROFILE = "openrgd.manager-principal-admission.v0.1.0-lab"
OPERATIONAL_DISPOSITION = "HOLD"


@dataclass(frozen=True, repr=False)
class Enrollment:
    """Preselected by the owner, including the subject, never learned at login."""
    expected: ExpectedIdentity
    profile_ref: str
    binding_issuer_ref: str
    claim_sha256: str
    target_id: str
    target_sha256: str
    certificate_sha256: str
    session: str | None


@dataclass(frozen=True, repr=False)
class Window:
    """Exact fixture appointment scope. Configuration visibility has no standing."""
    grant_sha256: str
    policy_sha256: str
    action: str
    purpose: str
    not_before: int
    expires_at: int


@dataclass(frozen=True, repr=False)
class Current:
    """Synthetic external inputs, separately re-read for each gate."""
    window: Window
    operator_claim: bytes
    operator_row: dict
    console_claim: bytes
    console_row: dict
    status: str


def compare_direct(role, principal, pin, raw, row, lower, upper):
    """Reuse the actual PERIPH projection and Core comparator. No aliases."""
    expected = pin.expected
    actor, kind, target, key = {
        OPERATOR: ("human", "HUMAN", "HUMAN_APPOINTMENT", "appointment"),
        SERVICE: ("workload", "WORKLOAD", "WORKLOAD_SERVICE", "service"),
    }[role]
    require(type(expected) is ExpectedIdentity and expected.actor_kind == actor
            and expected.issuer == "lab" and expected.subject == role + "-one"
            and expected.client_id == role + "-client" and expected.audience == "manager-lab"
            and expected.required_scope == "fixture.install", "DENIED")
    # Use v0.1's exact grammar, including the shorter issuer alphabet.
    require(check("Principal", principal) == dict(
        issuer=expected.issuer, subject=expected.subject,
        certificate_sha256=pin.certificate_sha256), "DENIED")
    try:
        view = project_current(row, expected, principal["certificate_sha256"][7:],
                               utc_lower=lower, utc_upper=upper)
        require(view.session == pin.session and view.grants_authority is False
                and view.actuation_enabled is False, "DENIED")
        projection = PrincipalProjection(kind, view.issuer, view.subject, pin.profile_ref,
                                         view.client_id, expected.audience)
        result = compare_claim(raw, projection, expected_claim_sha256=pin.claim_sha256)
        claim = claim_shape(raw)
    except (IdentityDenied, ReviewError):
        # Never pass identity details through a wire error.
        raise Rejected("DENIED") from None
    require(result["status"] == "MATCHED_DECLARATIONS_ONLY" and all(
        result[k] is False for k in ("grants_authority", "actuation_enabled",
                                     "identity_verified", "current_authority_verified", "target_verified"))
        and claim["binding_issuer_ref"] == pin.binding_issuer_ref
        and claim["target"] == {"kind": target, key: {"record_id": pin.target_id,
                                                       "sha256": pin.target_sha256}}, "DENIED")
    return view.expires_at


class LabAdmission:
    """One local withdrawal order. No durable external status or live holder verifier."""

    def __init__(self, *, operator, console, window, read_current):
        self.operator, self.console = operator, console
        self.window, self.read_current = window, read_current
        self._lock = threading.Lock()
        self._withdrawn = False
        self._started = time.time(), time.monotonic()
        require(type(window) is Window and window.action == "install"
                and window.purpose == "calibration-lab"
                and type(window.not_before) is int and type(window.expires_at) is int
                and window.not_before < window.expires_at, "DENIED")
        require(operator.expected.client_id != console.expected.client_id
                and operator.target_id != console.target_id
                and operator.certificate_sha256 != console.certificate_sha256, "DENIED")

    def withdraw(self):
        """One-way, serialized against local admission, never an undo of RUNNING."""
        with self._lock:
            self._withdrawn = True

    def _time(self):
        now = time.time()
        estimate = self._started[0] + time.monotonic() - self._started[1]
        require(abs(now - estimate) <= 1, "UNAVAILABLE")
        return int(min(now, estimate)), int(max(now, estimate))

    def _current(self, owner):
        require(not self._withdrawn, "DENIED")
        w = self.window
        require(owner.grant["target_id"] == "cal-lab-1"
                and owner.grant_sha == w.grant_sha256
                and digest(owner.policy) == w.policy_sha256, "DENIED")
        current = self.read_current()
        require(type(current) is Current, "UNAVAILABLE")
        if current.status in ("WITHDRAWN", "LOST", "CLONE_CONFLICT", "RETIRED"):
            self._withdrawn = True
        require(not self._withdrawn, "DENIED")
        require(current.status == "CURRENT", "UNAVAILABLE")
        require(type(current.window) is Window and current.window == w
                and type(current.window.not_before) is int
                and type(current.window.expires_at) is int, "DENIED")
        lo, hi = self._time()
        require(w.not_before <= lo <= hi < w.expires_at, "DENIED")
        op = compare_direct(OPERATOR, owner.grant[OPERATOR], self.operator,
                            current.operator_claim, current.operator_row, lo, hi)
        service = compare_direct(SERVICE, owner.grant[SERVICE], self.console,
                                 current.console_claim, current.console_row, lo, hi)
        return min(op, service, w.expires_at, owner.grant["expires_at"])

    def _mapping(self, owner):
        return digest(encode_proposal(dict(profile=PROFILE, scope=owner.scope,
            owner_cert=digest(read_private(owner.config / "cert.pem")),
            operator=self.operator.claim_sha256, console=self.console.claim_sha256,
            operator_session=self.operator.session, console_session=self.console.session)))

    def _context(self, mapping, review_sha):
        return digest(encode_proposal(dict(
            profile=PROFILE, mapping=mapping, review=review_sha,
            grant=self.window.grant_sha256, policy=self.window.policy_sha256,
            action=self.window.action, purpose=self.window.purpose,
            not_before=self.window.not_before, expires_at=self.window.expires_at)))

    def access(self, owner):
        with self.control(owner):
            pass

    @contextmanager
    def control(self, owner):
        with self._lock:
            self._current(owner)
            yield

    def history(self, owner, db):
        """Never adopt legacy jobs or migrate an appointment by certificate alone."""
        mapping = self._mapping(owner)
        triggers = {row[0] for row in db.execute("SELECT name FROM sqlite_master WHERE type='trigger'")}
        require({"binding_no_UPDATE", "binding_no_DELETE"} <= triggers, "DENIED")
        missing = db.execute("""SELECT 1 FROM jobs j LEFT JOIN operation_approvals a
          ON a.job_id=j.job_id AND a.phase='submit' WHERE a.job_id IS NULL LIMIT 1""")
        require(not missing.fetchone(), "DENIED")
        rows = db.execute("""SELECT a.phase,a.proof,b.mapping,b.commitment,b.context
          FROM operation_approvals a LEFT JOIN operation_bindings b USING(job_id,phase)""")
        for phase, proof, stored, commitment, context in rows:
            original = decode("Proof", proof)
            require(stored == mapping and context == self._context(mapping, original["review_sha256"])
                    and original["grant_sha256"] == self.window.grant_sha256
                    and commitment == _commitment(phase, proof, stored, context), "DENIED")

    @contextmanager
    def guard(self, owner, phase, item, db):
        with self._lock:
            until = self._current(owner)
            review = item.value
            if phase == "prepare" and item.binding is None:
                # Freeze the shortest visible window before hashing the review.
                review["expires_at"] = min(review["expires_at"], until)
            mapping = self._mapping(owner)
            # Only commitments of private fixture context enter the owner's
            # existing journal. No session value or identity projection on wire.
            context = self._context(mapping, item.result()["review_sha256"])
            require(review["scope_sha256"] == owner.scope and review["grant_sha256"] == owner.grant_sha
                    and review["service_instance_id"] == owner.instance
                    and review["plan"]["policy_sha256"] == self.window.policy_sha256, "DENIED")
            if phase == "prepare" and item.binding is None:
                item.binding = context
            require(item.binding == context, "DENIED")
            if phase in ("submit", "run"):
                require(item.state == "APPROVED" and db is not None, "DENIED")
                _record(db, review["job_id"], phase, mapping, context, item.result()["review_sha256"])
                until = min(until, self._current(owner))
            owner._active()
            require(self._time()[1] < min(until, review["expires_at"])
                    and time.monotonic() < item.deadline, "APPROVAL_EXPIRED")
            yield  # local lock covers the state change or the SQLite commit


def _commitment(phase, proof, mapping, context):
    return digest(encode_proposal(dict(profile=PROFILE, phase=phase, proof=digest(proof),
                                       mapping=mapping, context=context)))


def _record(db, jid, phase, mapping, context, review_sha):
    """Append to the existing journal transaction. No separate database or writer."""
    proof = db.execute("SELECT proof FROM operation_approvals WHERE job_id=? AND phase=?",
                       (jid, phase)).fetchone()[0]
    require(decode("Proof", proof)["review_sha256"] == review_sha, "DENIED")
    db.execute("""CREATE TABLE IF NOT EXISTS operation_bindings (
        job_id TEXT NOT NULL, phase TEXT NOT NULL, mapping TEXT NOT NULL, context TEXT NOT NULL,
        commitment TEXT NOT NULL, PRIMARY KEY(job_id,phase),
        FOREIGN KEY(job_id,phase) REFERENCES operation_approvals(job_id,phase))""")
    for action in ("UPDATE", "DELETE"):
        db.execute(f"""CREATE TRIGGER IF NOT EXISTS binding_no_{action} BEFORE {action}
          ON operation_bindings BEGIN SELECT RAISE(ABORT,'immutable binding'); END""")
    db.execute("INSERT INTO operation_bindings VALUES (?,?,?,?,?)",
               (jid, phase, mapping, context, _commitment(phase, proof, mapping, context)))
