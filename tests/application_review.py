"""Read the actual ten-wheel test environment. Never use an operator prefix."""
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest

import application_admission as core
from proposal import digest, encode_proposal as encode, parse
from rgd_module_manager import application_review as review

SITE = Path(os.environ["APP_SITE"])
WORK = Path(os.environ["APP_WORK"])
RESOURCE = "rgd_profile/static/index.html"


class Observation(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.inputs = dict(registry_review=(WORK / "registry-review.json").read_bytes(),
                          materials=(WORK / "materials.json").read_bytes(),
                          selection_raw=(Path(core.__file__).parent / "applications/profile-9.json").read_bytes(),
                          lock=(WORK / "requirements.lock").read_bytes(),
                          wheels={f.name: f.read_bytes() for f in (WORK / "wheelhouse").iterdir()})

    def test_exact_observation(self):
        raw = review.observe(site=SITE, **self.inputs)
        doc = parse(raw)
        self.assertEqual(digest(raw), "sha256:2e27330b5a5140244880039c7f43c2b87c497a75aef4eb8d4aa290e3ece5fa84")
        self.assertEqual((doc["wheel_count"], doc["site_files"], len(doc["application_resources"])), (10, 753, 3))
        self.assertEqual(doc["release"], "HOLD")
        self.assertIs(doc["payload_verified"], True)
        self.assertIs(doc["dependency_publishers_verified"], False)
        self.assertEqual(len(doc["missing_external_publisher_reviews"]), 7)
        for flag in ("manager_installed", "executable_verified", "build_receipt_issued",
                     "installable", "runtime_evaluated", "grants_authority"):
            self.assertIs(doc[flag], False)
        for module in ("tools.application_intake", "rgd_profile", "openrgd", "rgd_module_manager.jobs"):
            self.assertNotIn(module, sys.modules)
        print("MANAGER_APPLICATION_OBSERVATION", digest(raw), "HOLD")

    def test_independent_pins_and_release_scope(self):
        for key in ("registry_review", "selection_raw", "materials", "lock"):
            with self.subTest(key=key), self.assertRaises(ValueError):
                review.observe(site=SITE, **dict(self.inputs, **{key: self.inputs[key] + b" "}))
        forged = encode(dict(parse(self.inputs["registry_review"]), installable_by_manager=True))
        with self.assertRaisesRegex(ValueError, "APPLICATION_REGISTRY_PIN"):
            review.observe(site=SITE, **dict(self.inputs, registry_review=forged))
        with self.assertRaisesRegex(ValueError, "APPLICATION_LOCK"):
            altered = dict(self.inputs["wheels"])
            altered["rgd-0.1.1-py3-none-any.whl"] += b"x"
            review.observe(site=SITE, **dict(self.inputs, wheels=altered))

    def test_previous_same_version_lock_is_ineligible(self):
        old = (Path(core.__file__).parent / "applications/profile-7.lock").read_bytes()
        with self.assertRaisesRegex(ValueError, "APPLICATION_LOCK_PIN"):
            review.observe(site=SITE, **dict(self.inputs, lock=old))

    def test_changed_installed_bytes_and_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = shutil.copytree(SITE, Path(tmp) / "site")
            for key in (RESOURCE, "openrgd/main.py", "pygments/__init__.py",
                        "rgd_profile-0.1.0.dist-info/licenses/LICENSE",
                        "rgd-0.1.1.dist-info/METADATA", "rgd-0.1.1.dist-info/RECORD"):
                path = root / key
                original = path.read_bytes()
                path.write_bytes(b"!" + original[1:])
                with self.subTest(key=key), self.assertRaises(ValueError):
                    review.observe(site=root, **self.inputs)
                path.write_bytes(original)

    def test_missing_extra_links_and_fake_vcs_evidence(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = shutil.copytree(SITE, Path(tmp) / "site")
            for key in ("sitecustomize.py", "extra.pth", "rgd-0.1.1.dist-info/direct_url.json"):
                extra = root / key
                extra.write_bytes(b"{}")
                with self.subTest(key=key), self.assertRaisesRegex(ValueError, "APPLICATION_FILE"):
                    review.observe(site=root, **self.inputs)
                extra.unlink()
            path = root / RESOURCE
            other = Path(tmp) / "copy"
            path.rename(other)
            with self.assertRaisesRegex(ValueError, "APPLICATION_MISSING"):
                review.observe(site=root, **self.inputs)
            for link in (os.symlink, os.link):
                link(other, path)
                with self.subTest(link=link.__name__), self.assertRaisesRegex(ValueError, "APPLICATION_FILE"):
                    review.observe(site=root, **self.inputs)
                path.unlink()


if __name__ == "__main__":
    unittest.main(verbosity=2)
