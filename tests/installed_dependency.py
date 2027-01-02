"""Offline Manager acceptance against the ten real wheels and Registry test transfer."""
from copy import deepcopy
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

import application_admission as core
from proposal import digest, encode_proposal as encode, parse
from rgd_module_manager import installed_dependency as trust

SITE = Path(os.environ["APP_SITE"])
WORK = Path(os.environ["APP_WORK"])
TEST = WORK / "test-builds"


def inputs(signed):
    # The conformance harness is the reviewer for these disposable keys only.
    pins = parse((TEST / "pins.json").read_bytes()) if signed else None
    proofs = {r: {k: (TEST / (r + "." + k)).read_bytes() for k in ("policy", "attestation")}
              for r in ("application", "companion")} if signed else None
    return dict(site=SITE, registry_review=(WORK / "registry-review.json").read_bytes(),
                materials=(WORK / "materials.json").read_bytes(), producer=(WORK / "producer-materials.json").read_bytes(),
                selection_raw=(Path(core.__file__).parent / "applications/profile-9.json").read_bytes(),
                lock=(WORK / "requirements.lock").read_bytes(),
                wheels={f.name: f.read_bytes() for f in (WORK / "wheelhouse").iterdir()},
                resolution=(TEST / "resolution.json").read_bytes(),
                registry_provenance=(TEST / ("paired.json" if signed else "unsigned.json")).read_bytes(),
                registry_sha256=pins["registry_sha256"] if signed else trust.UNSIGNED,
                policy_pins=pins["policy_pins"] if signed else None, proofs=proofs)


class InstalledTrust(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.base, cls.pair = inputs(False), inputs(True)
        cls.unsigned, cls.checked = trust.review(**cls.base), trust.review(**cls.pair)

    def test_exact_files_and_independent_scope(self):
        for raw, signed in ((self.unsigned, False), (self.checked, True)):
            doc = parse(raw)
            self.assertEqual((doc["site_files"], doc["installed_core_files"]), (753, 104))
            self.assertEqual(doc["core_inventory_sha256"],
                             "sha256:1ff98219182399bf23931965c19cb698ec3a79b0680e2481e109bf1a162d9fab")
            self.assertEqual(doc["release"], "HOLD")
            self.assertEqual(doc["alternative_approval_count"], 0)
            self.assertIs(doc["both_signatures_verified"], signed)
            self.assertEqual(len(doc["signatures"]), 2 if signed else 0)
            self.assertEqual(bool(doc["candidate_decision_sha256"]), signed)
            for key in ("dependency_publishers_verified", "operational_builders_approved", "dependency_trust_admitted",
                        "held_documents_approved", "build_receipt_issued", "manager_installed", "installable",
                        "runtime_evaluated", "grants_authority"):
                self.assertIs(doc[key], False)
            self.assertFalse({"commit", "version", "url", "source_files"}.intersection(doc))
            self.assertNotIn(os.fsencode(SITE), raw)
        for key in ("site_binding_sha256", "site_inventory_sha256", "observation_sha256"):
            self.assertEqual(parse(self.unsigned)[key], parse(self.checked)[key])
        for name in ("tools.application_owner_approval", "tools.application_provenance_review", "openrgd",
                     "rgd_profile", "rgd_module_manager.jobs"):
            self.assertNotIn(name, sys.modules)
        print("INSTALLED_DEPENDENCY_REPLAY", trust.UNSIGNED, "753 files, 104 Core, 0 admissions, HOLD")

    def test_clean_process_restart(self):
        with tempfile.TemporaryDirectory() as tmp:
            evidence = Path(tmp) / "previous.json"
            evidence.write_bytes(self.checked)
            mode = "-BO" if sys.flags.optimize else "-B"
            subprocess.run([sys.executable, mode, str(Path(__file__).resolve()), "--recheck",
                            str(evidence), digest(self.checked)], check=True, cwd=tmp, timeout=60)

    def test_changed_evidence_or_pin_and_unsigned_downgrade(self):
        for old, pin in ((self.checked + b" ", digest(self.checked)), (self.checked, digest(self.unsigned))):
            with self.assertRaisesRegex(ValueError, "INSTALLED_PREVIOUS_PIN"):
                trust.verify_current(old, expected_sha256=pin, **self.pair)
        with self.assertRaisesRegex(ValueError, "INSTALLED_STALE_OBSERVATION"):
            trust.verify_current(self.checked, expected_sha256=digest(self.checked), **self.base)
        for key in ("resolution", "registry_provenance", "producer", "lock"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                trust.review(**dict(self.pair, **{key: self.pair[key] + b" "}))

    def test_no_proof_or_policy_substitution(self):
        proofs = deepcopy(self.pair["proofs"])
        proofs["companion"]["attestation"] = proofs["application"]["attestation"]
        pins = self.pair["policy_pins"]
        for change in (dict(proofs=proofs), dict(policy_pins=None), dict(proofs=None),
                       dict(policy_pins=dict(pins, application=pins["companion"])),
                       dict(proofs=None, policy_pins=None),
                       dict(registry_provenance=self.base["registry_provenance"], registry_sha256=trust.UNSIGNED)):
            with self.assertRaises(ValueError):
                trust.review(**dict(self.pair, **change))

    def test_repinning_cannot_promote(self):
        for key, value in (("role_key_separation_checked", False), ("release", "PASS"),
                           ("alternative_approval_count", 7), ("grants_authority", True),
                           ("role_check_namespace", "org.openrgd"), ("installable", True),
                           ("held_documents_approved", True), ("independent_companion_builder_verified", True)):
            doc = parse(self.pair["registry_provenance"])
            target = doc["candidate_owner_review"] if key in ("installable", "independent_companion_builder_verified") else doc
            target[key] = value
            raw = encode(doc)
            with self.subTest(key=key), self.assertRaises(ValueError):
                trust.review(**dict(self.pair, registry_provenance=raw, registry_sha256=digest(raw)))

    def test_same_bytes_different_site_or_replaced_directory(self):
        with tempfile.TemporaryDirectory() as tmp:
            other = Path(tmp).resolve() / "copy"
            shutil.copytree(SITE, other)
            args = dict(self.pair, site=other)
            copy = trust.review(**args)
            self.assertEqual(parse(copy)["site_inventory_sha256"], parse(self.checked)["site_inventory_sha256"])
            self.assertNotEqual(parse(copy)["site_binding_sha256"], parse(self.checked)["site_binding_sha256"])
            other.rename(other.with_name("old"))
            shutil.copytree(SITE, other)
            with self.assertRaisesRegex(ValueError, "INSTALLED_STALE_OBSERVATION"):
                trust.verify_current(copy, expected_sha256=digest(copy), **args)

    def test_changed_payload_and_semantically_equivalent_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            site = Path(tmp).resolve() / "copy"
            shutil.copytree(SITE, site)
            args = dict(self.pair, site=site)
            old = trust.review(**args)
            for name in ("openrgd/core/profile.py", "rgd_profile/static/index.html", "typer/__init__.py",
                         "rgd-0.1.1.dist-info/RECORD"):
                path = site / name
                original = path.read_bytes()
                if name.endswith("/RECORD"):
                    # 4K checks RECORD membership. 4L also pins actual bytes.
                    path.write_bytes(b"".join(reversed(original.splitlines(keepends=True))))
                    code = "INSTALLED_STALE_OBSERVATION"
                else:
                    path.write_bytes(b"!" + original[1:])
                    code = "APPLICATION_CHANGED"
                with self.subTest(name=name), self.assertRaisesRegex(ValueError, code):
                    trust.verify_current(old, expected_sha256=digest(old), **args)
                path.write_bytes(original)


if __name__ == "__main__":
    if sys.argv[1:2] == ["--recheck"]:
        trust.verify_current(Path(sys.argv[2]).read_bytes(), expected_sha256=sys.argv[3], **inputs(True))
    else:
        unittest.main(verbosity=2)
