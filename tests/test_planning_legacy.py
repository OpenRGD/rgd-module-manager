"""Real legacy backend through common discovery, private synthetic install fixtures."""
import tempfile
from pathlib import Path
from copy import deepcopy
import unittest
from unittest.mock import patch

from rgd_registry import core as legacy
from test_registry import make_fake_source,make_fake_build
from rgd_module_manager.legacy import LegacyReader
from rgd_module_manager.discovery import discover_legacy,exact_status
from planning_contract import PlanningError,validate_discovery
from proposal import encode_proposal,digest

class LegacyDiscoveryTests(unittest.TestCase):
    def setUp(self):
        self.temp=tempfile.TemporaryDirectory();self.addCleanup(self.temp.cleanup)
        self.prefix=Path(self.temp.name)
        self.reader=LegacyReader(self.prefix)
        d=legacy.catalog()[0];self.key=d["id"],d["version"]
    def inspect(self,expected):
        result=discover_legacy(self.reader)
        validate_discovery(encode_proposal(result))
        self.assertEqual(result["source_kind"],"LEGACY_LOCAL")
        self.assertIsNone(result["catalog_scope"])
        self.assertEqual(result["source_sha256"],digest(encode_proposal(self.reader.catalog())))
        row=exact_status(result,*self.key)
        for k in ("functional_roles","dependencies","artifact"):
            self.assertIsNone(row[k])
        self.assertEqual((row["local_status"]["installation"],row["local_status"]["integrity"]),expected)
        self.assertEqual(row["local_status"]["execution"],"unknown")
        self.assertFalse(row["installable"])
    def populate(self,build=False):
        with patch.object(legacy,"_fetch_pinned",side_effect=make_fake_source),\
             patch.object(legacy,"_run",side_effect=make_fake_build if build else AssertionError("build")),\
             patch.object(legacy,"_host",return_value="linux-x86_64"):
            return legacy.install(self.key[0],version=self.key[1],prefix=self.prefix,build=build)
    def test_absent_is_not_verified_local(self):self.inspect(("absent","unknown"))
    def test_source_only_is_not_running(self):
        self.populate();self.inspect(("source_only","verified_local"))
    def test_ready_is_present_not_health_or_compatibility(self):
        self.populate(True);self.inspect(("present","verified_local"))
    def test_tampered_is_not_present_verified(self):
        installed=self.populate(True);Path(installed["binary"]).write_bytes(b"changed")
        self.inspect(("unknown","mismatch"))
    def test_legacy_unrepresentable_version_is_not_renamed(self):
        d=deepcopy(legacy.catalog()[0]);d["version"]="00.2.0"
        with patch.object(legacy,"catalog",return_value=[d]),\
             patch.object(legacy,"status_of",return_value={"module_id":d["id"],"version":d["version"],"status":"not_installed"}):
            with self.assertRaises(PlanningError):discover_legacy(self.reader)

if __name__=="__main__":unittest.main(verbosity=2)
