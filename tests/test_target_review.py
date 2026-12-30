"""Replay D.4 artifacts, then exercise the signed flow on two admitted test roots."""
import os
from pathlib import Path
import platform
import shutil
import sys
import unittest
from unittest.mock import patch

from proposal import digest, encode_proposal as encode, parse
import provenance_fixture
from published_release import validate_pair
import target_evidence as evidence
from tools.target_review import TargetReview, publish_reviewed, review_policy
from trust_fixture import build_fixture

from rgd_module_manager import acquisition, target_review
from rgd_module_manager.artifact_evidence import Rejected
from test_package_closure import local_host
from test_published import PublishedCase, prepare, private, write

WORK = Path(os.environ["RGD_TARGET_WORK"])
PYTHON = platform.python_version()
OWNER = b"Test release policy for an offline target"
EXE = digest(Path(sys.executable).read_bytes())


def deps(owner):
    return {p.name: p.read_bytes() for p in (WORK / (owner + "-deps")).iterdir()}


def package(owner):
    path, = (WORK / (owner + "-wheel")).glob("*.whl")
    return path.name, path.read_bytes()


def source(root):
    inputs = build_fixture(root)
    path = Path(root) / "producer/pyproject.toml"
    extra = 'requires-python = ">=3.10"\ndependencies = ["jsonschema==4.26.0"]\n'
    path.write_text(path.read_text().replace("[project]\n", "[project]\n" + extra))
    return inputs


class ProducerInputs(unittest.TestCase):
    def test_exact_cognition_builds_are_distinct(self):
        lock = (WORK / "cog.txt").read_bytes()
        wheels = deps("cog")
        name, first = package("cog25")
        other_name, second = package("cog41")
        self.assertEqual(name, other_name)
        self.assertNotEqual(first, second)
        license_sha = digest((WORK / "cog25/LICENSE").read_bytes())
        self.assertEqual(license_sha, digest((WORK / "cog41/LICENSE").read_bytes()))
        reports = [evidence.generate(name, raw, PYTHON, lock, wheels, license_sha256=license_sha)
                   for raw in (first, second)]
        self.assertNotEqual(*reports)
        for raw in reports:
            result = parse(raw)
            self.assertEqual(len(result["dependencies"]), 6)
            self.assertEqual(sum(bool(p["native"]) for p in result["dependencies"]), 1)
            self.assertFalse(result["package_provenance_verified"] or result["installable"])
        with self.assertRaisesRegex(ValueError, "TARGET_REPLAY"):
            evidence.verify(reports[0], digest(reports[0]), name, second, PYTHON, lock, wheels,
                            license_sha256=license_sha)

    def test_periph_owner_set_or_lab_refusal(self):
        filename, raw = package("periph")
        lock = (WORK / "periph.txt").read_bytes()
        wheels = deps("periph")
        license_sha = digest((WORK / "periph/LICENSE").read_bytes())
        args = filename, raw, PYTHON, lock, wheels
        if sys.version_info.minor == 10:
            with self.assertRaisesRegex(ValueError, "TARGET_PYTHON_RANGE"):
                evidence.generate(*args, license_sha256=license_sha)
            native, = [name for name in wheels if name.startswith("rpds_py-")]
            with self.assertRaisesRegex(ValueError, "NATIVE_LIMIT"):
                evidence.inspect(native, wheels[native], evidence.target(PYTHON), set())
            return
        report = parse(evidence.generate(*args, license_sha256=license_sha))
        self.assertEqual(len(report["dependencies"]), 8)
        self.assertEqual(evidence.pins(lock), evidence.pins(evidence.candidate_lock(wheels)))
        self.assertEqual(report["target"]["profile"], "cp312-linux-x86_64")
        with self.assertRaisesRegex(ValueError, "TARGET_MISSING"):
            evidence.generate(filename, raw, PYTHON, (WORK / "cog.txt").read_bytes(),
                              deps("cog"), license_sha256=license_sha)
        # Keep the entire PERIPH inventory and substitute only the other
        # producer's jsonschema wheel to exercise the exact direct constraint.
        mixed = {k: v for k, v in wheels.items() if not k.startswith("jsonschema-")}
        mixed.update({k: v for k, v in deps("cog").items() if k.startswith("jsonschema-")})
        with self.assertRaisesRegex(ValueError, "TARGET_CONFLICT"):
            evidence.generate(filename, raw, PYTHON, evidence.candidate_lock(mixed),
                              mixed, license_sha256=license_sha)


class TargetCase(PublishedCase):
    host = staticmethod(local_host)

    @classmethod
    def setUpClass(cls):
        cls.inputs = {}
        with patch.object(provenance_fixture, "build_fixture", source):
            super().setUpClass()

    @classmethod
    def commit(cls, ledger, manifests, floor, key, inputs, *args, **kwargs):
        root = inputs["artifact_bytes"]["wheel"]
        wheels = deps("cog") if not cls.inputs else {}
        lock = (WORK / "cog.txt").read_bytes() if wheels else evidence.candidate_lock({})
        raw = evidence.generate(inputs["filename"], root, PYTHON, lock, wheels)
        targets = [TargetReview(PYTHON, lock, wheels, raw)]
        pair = validate_pair(*floor, ledger.catalog_id, ledger.ledger_id)
        policy = review_policy(pair, key, root, OWNER, targets)
        cls.inputs[digest(root)] = dict(wheels, **{"evidence.json": raw, "release-policy.json": policy,
                                                  "runtime.lock": lock})
        publication = prepare(ledger, manifests, floor, key, inputs, *args,
                              release_policy_raw=policy, **kwargs)
        return publish_reviewed(owner_policy_raw=OWNER, targets=targets, **publication)

    def setUp(self):
        super().setUp()
        self.start()
        write(self.lock, self.plan())
        self.kw.update(request=self.request, lock=self.lock)
        self.original = acquisition.acquire(**self.kw, source=self.inbox())
        shutil.rmtree(self.root / "inbox")
        self.runtimes, self.extensions = [], []
        for i, (sha, files) in enumerate(self.inputs.items()):
            folder = private(self.root / f"target-{i}")
            for name, raw in files.items():
                write(folder / name, raw)
            self.runtimes.append((sha, digest(OWNER), folder))
            report = parse(files["evidence.json"])
            self.extensions.extend(p["native"]["sha256"] for p in report["dependencies"] if p["native"])
        self.assertEqual(len(self.extensions), 1)
        self.params = dict(self.kw, host_id=self.host()["host_id"], interpreter_sha256=EXE,
                           runtimes=self.runtimes, extensions=self.extensions)

    def args(self):
        return ["--host-id", self.params["host_id"], "--interpreter-sha256", EXE,
                "--review-extension-sha256", self.extensions[0],
                *(arg for item in self.runtimes for arg in ("--runtime", *item))]



class SignedTargets(TargetCase):
    def test_signed_native_and_pure_reopen(self):
        before = self.state.read_bytes()
        result = target_review.review(**self.params)
        self.runtimes.reverse()
        self.assertEqual(result, self.cli("target_review", *self.args()))
        self.assertEqual(result["assessment_sha256"], digest(encode(self.original)))
        self.assertTrue(result["target_evidence_verified"])
        self.assertEqual(sorted(r["dependencies"] for r in result["releases"]), [0, 6])
        self.assertEqual(result["target"]["python"], PYTHON)
        self.assertFalse(result["package_provenance_verified"] or result["native_execution_verified"]
                         or result["environment_verified"] or result["installation_performed"])
        self.assertEqual(result["activation"], "HOLD")
        self.assertEqual(acquisition.acquire(**self.kw), self.original)
        self.assertEqual(before, self.state.read_bytes())

    def test_policy_host_and_scope(self):
        first, second = self.runtimes
        for changes in (dict(extensions=[]), dict(extensions=[digest(b"wrong")]),
                        dict(extensions=self.extensions * 2), dict(extensions=self.extensions + [EXE]),
                        dict(interpreter_sha256=digest(b"wrong")), dict(host_id="org.example.other"),
                        dict(runtimes=[first]), dict(runtimes=[second, second]),
                        dict(runtimes=[(first[0], EXE, first[2]), second]),
                        dict(runtimes=[(first[0], first[1], second[2]), second])):
            with self.subTest(keys=changes.keys()), self.assertRaises(ValueError):
                target_review.review(**dict(self.params, **changes))
        with patch.object(target_review.os, "confstr", return_value="glibc 2.16"), \
                self.assertRaisesRegex(Rejected, "TARGET_LIBC"):
            target_review.review(**self.params)
        with patch.object(target_review.sysconfig, "get_config_var", return_value="wrong"), \
                self.assertRaisesRegex(Rejected, "TARGET_HOST"):
            target_review.review(**self.params)
        with patch.object(target_review, "sys_tags", return_value=()), \
                self.assertRaisesRegex(Rejected, "TARGET_LOCAL_TAGS"):
            target_review.review(**self.params)

    def test_material_substitution_surplus_and_symlink(self):
        sha, _, directory = self.runtimes[0]
        native, = [p for p in self.inputs[sha] if p.startswith("rpds_py-")]
        for name in ("release-policy.json", "runtime.lock", "evidence.json", native):
            path = directory / name
            original = path.read_bytes()
            write(path, original + b"\n")
            with self.subTest(name=name), self.assertRaises(ValueError):
                target_review.review(**self.params)
            write(path, original)
        extra = directory / "other.whl"
        write(extra, b"extra")
        self.cli("target_review", *self.args(), reject=True)
        extra.unlink()
        (directory / native).rename(self.root / native)
        self.cli("target_review", *self.args(), reject=True)
        (directory / native).symlink_to(self.root / native)
        self.cli("target_review", *self.args(), reject=True)

    def test_withdrawal_and_revocation_override_retained_bytes(self):
        self.assertTrue(target_review.review(**self.params)["target_evidence_verified"])
        for index in (3, 4):
            self.load(self.stage(index, index + 3))
            self.cli("target_review", *self.args(), reject=True)


if __name__ == "__main__":
    unittest.main()
