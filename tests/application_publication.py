"""Restart the stock Manager on actual disposable Registry #4M publications."""
from copy import deepcopy
from dataclasses import replace
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import application_admission
from catalog_contract import AdmissionError
from planning_fixture import fixture_host, fixture_policy
from proposal import digest, encode_proposal as encode, parse
from rgd_module_manager import application_publication as application, catalog, publications

WORK = Path(os.environ["APP_WORK"])
RELEASE = WORK / "test-publication"
BUILD = WORK / "test-builds"
KEY = ("org.example.profile", "0.1.0")
PINS = parse((RELEASE / "selections.json").read_bytes())


def evidence(prefix, config):
    # The disposable harness supplies independent selections outside the catalog.
    policies = parse((BUILD / "pins.json").read_bytes())["policy_pins"]
    owner = application.Selection(*KEY, "org.example", PINS["receipt_sha256"], PINS["policy_sha256"],
                                  PINS["decision_sha256"], policies["application"], policies["companion"])
    return dict(prefix=prefix, config=config, selection=owner,
                policy_raw=(RELEASE / "policy.json").read_bytes(), decision_raw=(RELEASE / "decision.json").read_bytes(),
                manifest_raw=(RELEASE / "manifest.json").read_bytes(),
                descriptor_bytes={"extensions/on-demand.json": (RELEASE / "descriptor.json").read_bytes()},
                resolution_raw=(BUILD / "resolution.json").read_bytes(), producer=(WORK / "producer-materials.json").read_bytes(),
                selection_raw=(Path(application_admission.__file__).parent / "applications/profile-9.json").read_bytes(),
                materials=(WORK / "materials.json").read_bytes(), lock=(WORK / "requirements.lock").read_bytes(),
                wheels={f.name: f.read_bytes() for f in (WORK / "wheelhouse").iterdir()},
                proofs={r: {k: (BUILD / (r + "." + k)).read_bytes() for k in ("policy", "attestation")}
                        for r in ("application", "companion")})


def restart(prefix, config, phase):
    observed = publications.inspect(prefix=prefix, config=config)
    row, = observed["entries"]
    expected = None if phase == "reserved" else PINS["receipt_sha256"]
    state = "RESERVED_CANDIDATE" if phase in ("reserved", "published") else phase.upper()
    if (row["catalog_state"] != state or row["publication_receipt_sha256"] != expected
            or row["selectable_as_published"] is not (phase == "published")):
        raise RuntimeError("Manager history changed")
    try:
        result = application.inspect(**evidence(prefix, config))
    except AdmissionError as exc:
        code = "PUBLICATION_REQUIRED" if phase == "reserved" else "RELEASE_NOT_SELECTABLE"
        if phase == "published" or str(exc) != code:
            raise
    else:
        if (phase != "published" or result["publication_receipt_sha256"] != expected
                or result["installation_eligibility"] != "HOLD" or not result["both_signatures_verified"]
                or any(result[k] for k in ("grants_authority", "installable", "runtime_evaluated", "build_receipt_issued",
                                           "dependency_publishers_verified", "operational_approval"))):
            raise RuntimeError("Application scope changed")
    if ({"tools.release_ledger", "tools.application_publication", "admission", "rgd_profile",
         "openrgd", "rgd_module_manager.jobs", "rgd_module_manager.cli_execution"} & set(sys.modules)
            or (prefix / "modules").exists()):
        raise RuntimeError("Unexpected writer, provider or installation")
    print("MANAGER_APPLICATION", phase, "HOLD")


class Consumer(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.prefix = self.root / "prefix"
        self.prefix.mkdir(mode=0o700)
        self.config = self.root / "config.json"

    def update(self, phase, corrupt=False, *, host=None):
        first = phase == "reserved"
        pins = {k + "_sha256": PINS[phase][k + "_sha256"] for k in ("catalog", "published", "timestamp")}
        with tempfile.TemporaryDirectory(dir=self.root) as tmp:
            directory = Path(tmp)
            for path in (RELEASE / phase).iterdir():
                dst = directory / path.name
                shutil.copyfile(path, dst)
                dst.chmod(0o600)
            if corrupt:
                data = (RELEASE / "reserved/published.json").read_bytes()
                (directory / "published.json").write_bytes(data)
                pins = dict(pins, published_sha256=digest(data))
            preview = parse((directory / "catalog.json").read_bytes())
            inputs = dict(pins, root_sha256=PINS["reserved"]["root_sha256"])
            self.config.write_bytes(encode(dict(schema_version=catalog.PAIRED_CONFIG, grants_authority=False,
                host=host or fixture_host(), policy=fixture_policy([KEY], catalog_id=preview["catalog_id"],
                                                          ledger_id=preview["ledger_id"]), **inputs)))
            self.config.chmod(0o600)
            with catalog.provision(self.prefix, self.config, bundle=directory, bootstrap=first) as ctx:
                self.assertTrue(ctx["preview_valid"]())

    def test_reopen_every_state_without_the_bundle(self):
        for phase in ("reserved", "published", "withdrawn", "revoked"):
            self.update(phase)
            mode = "-BO" if sys.flags.optimize else "-B"
            subprocess.run([sys.executable, mode, str(Path(__file__).resolve()), "--restart",
                            str(self.prefix), str(self.config), phase], cwd=self.root, timeout=60, check=True)
        with self.assertRaises(ValueError):
            self.update("published")

    def test_exact_policies_proofs_and_wheel_required(self):
        self.update("reserved")
        self.update("published")
        args = evidence(self.prefix, self.config)
        report = application.inspect(**args)
        self.assertEqual(report["binding_sha256"], digest(encode(parse(args["policy_raw"])["binding"])))
        self.assertEqual(report["publication_scope"], "OFFLINE_APPLICATION_CANDIDATE")
        for field in ("policy_raw", "decision_raw", "resolution_raw", "producer", "manifest_raw", "lock"):
            with self.subTest(field=field), self.assertRaises(AdmissionError):
                application.inspect(**dict(args, **{field: args[field] + b" "}))
        for field in ("application_policy_sha256", "companion_policy_sha256", "policy_sha256",
                      "decision_sha256", "receipt_sha256"):
            with self.subTest(pin=field), self.assertRaises(AdmissionError):
                application.inspect(**dict(args, selection=replace(args["selection"], **{field: digest(b"other")})))
        proofs = deepcopy(args["proofs"])
        proofs["companion"]["attestation"] = proofs["application"]["attestation"]
        wheels = dict(args["wheels"])
        wheels["rgd-0.1.1-py3-none-any.whl"] += b"x"
        for change in (dict(proofs=proofs), dict(wheels=wheels), dict(proofs=None)):
            with self.assertRaises(AdmissionError):
                application.inspect(**dict(args, **change))
        self.assertEqual(application.inspect(**args), report)

    def test_validly_encoded_but_uncommitted_catalog_is_refused(self):
        self.update("reserved")
        with self.assertRaises(ValueError):
            self.update("published", corrupt=True)
        with self.assertRaises(ValueError):
            application.inspect(**evidence(self.prefix, self.config))


if __name__ == "__main__":
    if sys.argv[1:2] == ["--restart"]:
        restart(Path(sys.argv[2]), Path(sys.argv[3]), sys.argv[4])
    else:
        unittest.main(verbosity=2)
