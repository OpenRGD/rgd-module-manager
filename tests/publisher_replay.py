"""Independent Manager replay under the real paired publication and origin policies."""
import os
from pathlib import Path
import shutil
import unittest

import dependency_origin as origin
import target_evidence
from proposal import digest, parse
from published_release import validate_pair
from rgd_module_manager import acquisition, target_review
from test_published import prepare, private, write
from test_target_review import OWNER, PYTHON, TargetCase, WORK, deps
from tools.producer_release import assess_distribution, prepare_policy, publish_producer

PROOFS = Path(os.environ["RGD_PUBLISHER_PROOFS"])
PINS = parse(Path(origin.__file__).with_name("reviews").joinpath("dependencies.json").read_bytes())


class PublisherReplay(TargetCase):
    @classmethod
    def setUpClass(cls):
        cls.origins = {}
        super().setUpClass()

    @classmethod
    def commit(cls, ledger, manifests, floor, key, inputs, *args, **kwargs):
        root = inputs["artifact_bytes"]["wheel"]
        wheels = deps("cog") if not cls.inputs else {}
        pins = [r for r in PINS if r["filename"] in wheels]
        proofs = {k: (PROOFS / (k + ".json")).read_bytes() for k in wheels}
        name, version, _, _ = target_evidence.identity(inputs["filename"], root)
        lock = f"{name}=={version} --hash={digest(root)}\n".encode()
        if wheels:
            lock += (WORK / "cog.txt").read_bytes()
        candidate, report = assess_distribution(inputs["filename"], root, PYTHON, lock, wheels, pins, proofs)
        owner = origin.owner_policy(digest(OWNER), [(report["evidence_sha256"], digest(lock), pins)])
        pair = validate_pair(*floor, ledger.catalog_id, ledger.ledger_id)
        policy = prepare_policy(pair, key, root, owner, digest(owner), [candidate])
        cls.inputs[digest(root)] = dict(wheels, **{"evidence.json": candidate.target.evidence,
                                                  "release-policy.json": policy,
                                                  "runtime.lock": candidate.target.lock})
        cls.origins[digest(root)] = {"owner-policy.json": owner, "producer.lock": lock,
                                    **{k + ".json": v for k, v in proofs.items()}}
        publication = prepare(ledger, manifests, floor, key, inputs, *args,
                              release_policy_raw=policy, **kwargs)
        return publish_producer(owner_policy_raw=owner, owner_policy_sha256=digest(owner),
                                candidates=[candidate], **publication)

    def setUp(self):
        super().setUp()
        for i, (sha, _, folder) in enumerate(self.runtimes):
            path = private(folder / "origin")
            for name, raw in self.origins[sha].items():
                write(path / name, raw)
            self.runtimes[i] = sha, digest(self.origins[sha]["owner-policy.json"]), folder
        self.params["verify_publishers"] = True

    def cli_review(self, *, reject=False):
        return self.cli("target_review", *self.args(), "--verify-publishers", reject=reject)

    def test_signed_reopen_and_hold(self):
        before = self.state.read_bytes()
        result = target_review.review(**self.params)
        self.runtimes.reverse()
        self.assertEqual(self.cli_review(), result)
        self.assertEqual(result["schema_version"], target_review.PUBLISHER_FORMAT)
        self.assertEqual(result["verified_publishers"], 6)
        self.assertEqual(sorted(r["verified_publishers"] for r in result["releases"]), [0, 6])
        self.assertTrue(result["dependency_publishers_verified"])
        self.assertFalse(result["package_provenance_verified"] or result["dependency_build_provenance_verified"]
                         or result["native_execution_verified"] or result["installation_performed"])
        self.assertIn("DEPENDENCY_BUILD_PROVENANCE_UNVERIFIED", result["reasons"])
        self.assertEqual(result["activation"], "HOLD")
        self.assertEqual(acquisition.acquire(**self.kw), self.original)
        self.assertEqual(before, self.state.read_bytes())

    def test_exact_inventory_and_no_fallback(self):
        sha, _, directory = self.runtimes[0]
        folder = directory / "origin"
        native, = [name for name in self.origins[sha] if name.startswith("rpds_py-")]
        for name in ("producer.lock", "owner-policy.json", native):
            path = folder / name
            original = path.read_bytes()
            write(path, original + b"x")
            with self.subTest(name=name), self.assertRaises(ValueError):
                target_review.review(**self.params)
            write(path, original)
        extra = folder / "extra.json"
        write(extra, b"{}")
        self.cli_review(reject=True)
        extra.unlink()
        (folder / native).rename(self.root / native)
        self.cli_review(reject=True)
        (folder / native).symlink_to(self.root / native)
        self.cli_review(reject=True)
        shutil.rmtree(folder)
        self.cli_review(reject=True)

    def test_current_disposition_wins(self):
        self.assertEqual(self.cli_review()["verified_publishers"], 6)
        for index in (3, 4):
            self.load(self.stage(index, index + 3))
            self.cli_review(reject=True)


if __name__ == "__main__":
    unittest.main()
