"""Read the integrated Registry through the real Manager and Core wire contract.

The compatibility run uses the Registry candidate as the local backend in a
disposable prefix. The deployed snapshot remains pinned in the legacy tests.
"""
import os
from pathlib import Path
import tempfile
import unittest
from uuid import uuid4

from rgd_registry import core as registry
from rgd_module_manager.installation import InstallationEngine
from rgd_module_manager.jobs import JobJournal
from rgd_module_manager.service import ManagerService
from service_contract import request, validate_response


class RegistryCompatibility(unittest.TestCase):
    def setUp(self):
        checkout = Path(os.environ["REGISTRY_UNDER_TEST"]).resolve()
        self.assertEqual(Path(registry.__file__).resolve(), checkout / "rgd_registry/core.py")
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        engine = InstallationEngine(self.root)
        self.journal = JobJournal.initialize(engine)
        self.service = ManagerService(engine, self.journal)
        self.before = self.journal.path.read_bytes()

    def tearDown(self):
        self.assertEqual(self.journal.path.read_bytes(), self.before)
        self.assertFalse((self.root / "modules").exists())

    def query(self, method, params, error=None):
        raw = request(uuid4().hex, method, params)
        reply = validate_response(raw, self.service.handle(raw))
        self.assertFalse(reply["grants_authority"])
        self.assertEqual(reply["status"], "ERROR" if error else "OK")
        self.assertEqual(reply["error"], {"code": error} if error else None)
        return reply["result"]

    def test_exact_published_inventory_and_empty_host(self):
        info = self.query("manager.describe", {})
        self.assertFalse(info["mutation_supported"])
        report = self.query("discovery.list", {"source_kind": "LEGACY_LOCAL"})
        self.assertFalse(report["installable"])
        keys = {(item["module_id"], item["module_version"]) for item in report["entries"]}
        self.assertEqual(keys, {(d["id"], d["version"]) for d in registry.catalog()})
        self.assertIn(("org.openrgd.calibration", "0.2.0"), keys)
        for module_id, version in keys:
            params = {"module_id": module_id, "module_version": version}
            row = self.query("discovery.status", {"source_kind": "LEGACY_LOCAL", **params})
            self.assertEqual(row["source_sha256"], report["source_sha256"])
            self.assertIn(row["entry"], report["entries"])
            self.assertFalse(row["entry"]["installable"])
            state = self.query("lifecycle.status", params)
            self.assertEqual([state[k] for k in ("installation", "activation", "execution", "health")],
                             ["absent", "disabled", "unknown", "unknown"])

    def test_pending_releases_do_not_inherit_legacy_eligibility(self):
        report = self.query("discovery.list", {"source_kind": "LEGACY_LOCAL"})
        self.assertNotIn("org.openrgd.imu", {item["module_id"] for item in report["entries"]})
        for module_id, version in (("org.openrgd.calibration", "0.2.1"),
                                   ("org.openrgd.visual-feedback", "0.3.0-alpha.1")):
            with self.subTest(module_id=module_id):
                params = {"module_id": module_id, "module_version": version}
                self.query("discovery.status", {"source_kind": "LEGACY_LOCAL", **params}, "NOT_FOUND")
                self.query("lifecycle.status", params, "NOT_FOUND")

    def test_no_preview_fallback_to_local_calibration(self):
        params = {"module_id": "org.openrgd.calibration", "module_version": "0.2.0"}
        self.query("discovery.status", {"source_kind": "CATALOG_PREVIEW", **params}, "SOURCE_UNAVAILABLE")
        self.query("discovery.status", {"source_kind": "LEGACY_LOCAL", **params})
        jobs = self.query("jobs.list", {"after_job_id": None, "limit": 1})
        self.assertEqual(jobs, {"jobs": [], "next_after_job_id": None})


if __name__ == "__main__":
    unittest.main(verbosity=2)
