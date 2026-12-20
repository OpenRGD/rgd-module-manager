"""Actual Console/Registry read parity; fake installs only in private test roots."""
from copy import deepcopy
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch
import socket
import subprocess

from rgd_registry import core as legacy
import server as console
from test_registry import make_fake_source,make_fake_build
from rgd_module_manager.legacy import LegacyReader,ManagerError
from rgd_module_manager.cli import main

class LegacyTests(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory();self.addCleanup(self.tmp.cleanup)
        self.prefix=Path(self.tmp.name)
        self.reader=LegacyReader(self.prefix)
        self.console=console.ModuleManager(self.prefix)
        d=legacy.catalog()[0]
        self.key=d["id"],d["version"]
    def parity(self,state):
        # A discovery/status operation cannot call an installer, process or
        # provider; fixture population below is a separate test-only operation.
        with patch.object(legacy,"install",side_effect=AssertionError("install")),\
             patch.object(legacy,"resolve_binary",side_effect=AssertionError("resolve")),\
             patch.object(subprocess,"Popen",side_effect=AssertionError("process")),\
             patch.object(socket,"socket",side_effect=AssertionError("network")):
            actual=self.reader.catalog()
            self.assertEqual(actual,self.console.catalog())
            self.assertEqual(self.reader.status(*self.key),actual["catalog"][0])
        self.assertEqual(actual["catalog"][0]["installation"]["state"],state)
        self.assertFalse(actual["auto_install"]);self.assertFalse(actual["actuation_enabled"])
        self.assertNotIn(str(self.prefix),json.dumps(actual))
        return actual
    def populate(self,build=False):
        with patch.object(legacy,"_fetch_pinned",side_effect=make_fake_source),\
             patch.object(legacy,"_run",side_effect=make_fake_build if build else AssertionError("build")),\
             patch.object(legacy,"_host",return_value="linux-x86_64"):
            return legacy.install(self.key[0],version=self.key[1],prefix=self.prefix,build=build)
    def test_not_installed_parity_no_new_files(self):
        self.parity("not_installed")
        self.assertEqual(list(self.prefix.iterdir()),[])
    def test_source_only_parity(self):
        self.populate();self.parity("source_only")
    def test_ready_parity_and_redaction(self):
        installed=self.populate(True)
        result=self.parity("ready")
        self.assertEqual(result["catalog"][0]["installation"]["binary_sha256"],installed["binary_sha256"])
        self.assertNotIn("binary",result["catalog"][0]["installation"])
    def test_tampered_source_parity(self):
        self.populate()
        path=self.prefix/"modules"/self.key[0]/self.key[1]/"source/src/marker.txt"
        path.write_text("tampered fixture")
        self.parity("tampered")
    def test_tampered_binary_parity(self):
        installed=self.populate(True)
        Path(installed["binary"]).write_bytes(b"changed")
        self.parity("tampered")
    def test_exact_key_no_floating_or_missing_version(self):
        for v in ("","latest",None,"99.0.0"):
            with self.subTest(v=v),self.assertRaises(ManagerError):self.reader.status(self.key[0],v)
    def test_dynamic_two_release_catalog_not_calibration_specific(self):
        first=legacy.catalog()[0];second=deepcopy(first)
        second.update(id="org.example.second-probe",version="1.0.0")
        def status(module_id,version,prefix):
            return {"module_id":module_id,"version":version,"status":"not_installed"}
        with patch.object(legacy,"catalog",return_value=[first,second]),patch.object(legacy,"status_of",side_effect=status):
            result=self.reader.catalog()
            self.assertEqual(result,self.console.catalog())
            self.assertEqual(len(result["catalog"]),2)
            self.assertEqual(self.reader.status(second["id"],second["version"])["descriptor"],second)
    def test_unknown_or_mismatched_backend_status_rejected(self):
        for status in ({"module_id":self.key[0],"version":self.key[1],"status":"running"},
                       {"module_id":"org.example.wrong","version":self.key[1],"status":"not_installed"},
                       {"module_id":self.key[0],"version":self.key[1],"status":"ready","binary_sha256":None}):
            with self.subTest(status=status),patch.object(legacy,"status_of",return_value=status),self.assertRaises(ManagerError):
                self.reader.catalog()
    def test_fixed_error_redaction(self):
        with patch.object(legacy,"catalog",side_effect=legacy.RegistryError("private path "+str(self.prefix))):
            with self.assertRaisesRegex(ManagerError,"LEGACY_CATALOG_UNAVAILABLE") as cm:self.reader.catalog()
            self.assertNotIn(str(self.prefix),str(cm.exception))
    def test_cli_exact_status_and_no_install_command(self):
        buf=io.StringIO()
        with contextlib.redirect_stdout(buf):
            self.assertEqual(main(["--prefix",str(self.prefix),"legacy-status",*self.key]),0)
        self.assertEqual(json.loads(buf.getvalue()),self.reader.status(*self.key))
        with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as cm:
            main(["--prefix",str(self.prefix),"install"])
        self.assertEqual(cm.exception.code,2)

if __name__=="__main__":unittest.main(verbosity=2)
