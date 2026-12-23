"""Private, disposable owner policy and independent mTLS participants for CI only."""
from pathlib import Path
import ssl
import time
from uuid import uuid4

from proposal import digest, encode_proposal
from rgd_module_manager import installation as inst
from rgd_module_manager.jobs import JobJournal
from rgd_module_manager.operation_contract import CAL, RELEASE, DESCRIPTOR, request, validate_response
from rgd_module_manager.operation_transport import call

TARGET = "cal-lab-1"


def write(path, data):
    path.write_bytes(encode_proposal(data))
    path.chmod(0o600)


def provision(directory, modes=("source_only", "build"), *, cancel=True, reconcile=True):
    from console_identities import identities
    root, config = directory / "state", directory / "manager"
    root.mkdir(mode=0o700)
    identities(directory, install=True)
    job = JobJournal.initialize(inst.InstallationEngine(root))
    prefix = inst.prefix_digest(root)
    policy = dict(schema_version=inst.POLICY, prefix_sha256=prefix, allowed_releases=[dict(
        module_id=CAL, module_version=RELEASE, descriptor_sha256=DESCRIPTOR, modes=list(modes))],
        allow_build_scripts="build" in modes, grants_authority=False)
    write(config / "policy.json", policy)
    now = int(time.time())

    def identity(role):
        der = ssl.PEM_cert_to_DER_cert((config / (role + ".pem")).read_text())
        return dict(issuer="lab", subject=role + "-one", certificate_sha256=digest(der))

    grant = dict(schema_version="openrgd.install-grant.v0.1-candidate", target_id=TARGET,
                 console=identity("console"), operator=identity("operator"), prefix_sha256=prefix,
                 modes=list(modes), allow_cancel=cancel, allow_reconcile=reconcile, revoked=False,
                 not_before=now - 5, expires_at=now + 1800)
    write(config / "grant.json", grant)
    return job


def draft(mode="source_only"):
    return encode_proposal(dict(schema_version=inst.REQUEST, module_id=CAL, module_version=RELEASE,
                                mode=mode, grants_authority=False))


class Peer:
    def __init__(self, directory, port, instance, role="console"):
        self.directory, self.port, self.instance, self.role = Path(directory), port, instance, role

    def send(self, method, params, *, target=TARGET):
        raw = request(self.instance, target, method, params)
        reply = call(self.directory / self.role, self.port, raw)
        return validate_response(raw, reply)

    def invoke(self, method, params):
        result = self.send(method, params)
        if result["status"] != "OK":
            raise RuntimeError(method + " failed with " + result["error"])
        return result["result"]

    def prepare(self, raw, jid=None):
        info = self.invoke("operations.describe", {})
        return self.invoke("install.prepare", dict(job_id=jid or uuid4().hex,
                           request_utf8=raw.decode(), source_kind="LEGACY_LOCAL",
                           source_sha256=info["source_sha256"]))


def reference(decision):
    review = decision["review"]
    return dict(job_id=review["job_id"], plan_sha256=review["plan_sha256"],
                review_sha256=decision["review_sha256"])
