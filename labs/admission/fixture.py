"""Only the existing disposable test identities. Never load a provider or a real account."""
from __future__ import annotations

from contextlib import contextmanager
from pathlib import Path
import tempfile
import threading
import time

from authorization_candidate.provider_identity import ExpectedIdentity
from authorization_candidate.external_authority import certificate_thumbprint
from operation_lab import Peer, provision
from proposal import digest, encode_proposal, parse
from rgd_module_manager.operation_contract import OPERATOR, SERVICE
from rgd_module_manager.operation_transport import serve
from rgd_module_manager.installation import InstallationEngine
from rgd_module_manager.jobs import JobJournal
from principals import Current, Enrollment, LabAdmission, Window


def _direct(role, cert, now):
    human = role == OPERATOR
    expected = ExpectedIdentity("lab", role + "-client", "human" if human else "workload",
                                "manager-lab", "fixture.install", role + "-one")
    session = "fixture-session" if human else None
    target = "fixture:appointment" if human else "fixture:service"
    record = dict(record_id=target, sha256=digest(target.encode()))
    location = dict(kind="HUMAN_APPOINTMENT", appointment=record) if human else dict(
        kind="WORKLOAD_SERVICE", service=record)
    profile = "fixture:direct-" + role
    claim = encode_proposal(dict(
        schema_version="openrgd_principal_binding_v0.1-candidate",
        record_type="PrincipalBindingClaim", record_id="fixture:binding-" + role,
        binding_issuer_ref="fixture:separate-binding-issuer", proof_refs=["fixture:unresolved"],
        principal=dict(kind=expected.actor_kind.upper(), issuer="lab", subject=role + "-one"),
        authentication_context=dict(profile_ref=profile, client_ref=expected.client_id,
                                    audience_ref="manager-lab"),
        target=location, state="DECLARED", grants_authority=False, identity_verified=False,
        actuation_enabled=False))
    pin = Enrollment(expected, profile, "fixture:separate-binding-issuer", digest(claim),
                     target, record["sha256"], cert, session)
    row = dict(active=True, iss="lab", sub=role + "-one", client_id=expected.client_id,
               aud="manager-lab", scope="fixture.install", iat=now - 2, exp=now + 290,
               token_type="Bearer", cnf={"x5t#S256": certificate_thumbprint(cert[7:])})
    if human:
        row["sid"] = session
    return pin, claim, row


class Fixture:
    def __init__(self, staged=None):
        if staged is None:
            self.temp = tempfile.TemporaryDirectory()
            self.path = Path(self.temp.name)
            self.journal = provision(self.path)
        else:
            # Only the CI provisioner supplies the private manager and state
            # directories here. The other roles have separate filesystems.
            self.path = staged
            self.journal = JobJournal(InstallationEngine(staged / "state"))
        self.config = self.path / "manager"
        raw = (self.config / "grant.json").read_bytes()
        self.grant = parse(raw)
        now = int(time.time())
        self.operator_pin, op_claim, op = _direct(OPERATOR, self.grant[OPERATOR]["certificate_sha256"], now)
        self.console_pin, console_claim, console = _direct(SERVICE, self.grant[SERVICE]["certificate_sha256"], now)
        self.window = Window(digest(raw), digest((self.config / "policy.json").read_bytes()),
                             "install", "calibration-lab", now - 1, now + 240)
        self.current = Current(self.window, op_claim, op, console_claim, console, "CURRENT")

    def profile(self):
        return LabAdmission(operator=self.operator_pin, console=self.console_pin,
                            window=self.window, read_current=lambda: self.current)

    @contextmanager
    def session(self):
        self.guard = self.profile()
        with serve(self.journal.root, self.config, 0, admission=self.guard) as listener:
            self.owner = listener.owner
            self.console = Peer(self.path, listener.port, self.owner.instance)
            self.operator = Peer(self.path, listener.port, self.owner.instance, OPERATOR)
            closing = threading.Event()
            listener.socket.settimeout(0.05)

            def listen():
                while not closing.is_set():
                    try:
                        listener.serve_one()
                    except TimeoutError:
                        pass

            thread = threading.Thread(target=listen, daemon=True)
            thread.start()
            try:
                yield self
            finally:
                closing.set()
                thread.join(6)
                if thread.is_alive():
                    raise RuntimeError("LISTENER_STILL_ACTIVE")


def terminal_pins(f, selected_job):
    """Trusted provisioner. No discovery, untrusted reference or operator key access."""
    from rgd_module_manager.discovery import discover_legacy
    from terminal import cert
    g = f.grant
    decision = f.owner.reviews[selected_job].result()
    pins = dict(profile="independent-operator-lab/1", port=f.console.port, instance=f.owner.instance,
                expected_review=decision["review_sha256"],
                target=g["target_id"], prefix=g["prefix_sha256"], modes=g["modes"],
                operator_cert=g["operator"]["certificate_sha256"],
                owner_cert=cert(f.config, "cert.pem"), grant_expiry=g["expires_at"],
                grant=f.window.grant_sha256, policy=f.window.policy_sha256,
                allow_cancel=g["allow_cancel"], allow_reconcile=g["allow_reconcile"],
                source=discover_legacy(f.owner.reader)["source_sha256"],
                scope=digest(encode_proposal({key: g[key] for key in
                                              ("target_id", "prefix_sha256", "operator", "console")})))
    return pins


def provision_terminal(f, selected_job):
    from operation_lab import write
    pins = terminal_pins(f, selected_job)
    write(f.path / "operator/owner.json", pins)
    return pins
