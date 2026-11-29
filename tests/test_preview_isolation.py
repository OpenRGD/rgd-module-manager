"""Run in a consumer-only process with only the three pinned Core contract paths."""
import sys
import unittest
from rgd_module_manager import preview

class ImportBoundaryTests(unittest.TestCase):
    def test_consumer_has_no_issuer_or_backend_imports(self):
        forbidden=("provenance","wheel_inspection","admission","rgd_registry","server","calibration_passive",
                   "tools.release_ledger","tools.provenance_ledger_authority","tools.project_catalog")
        for name in forbidden:
            with self.subTest(name=name):
                self.assertFalse(any(k==name or k.startswith(name+".") for k in sys.modules))
        self.assertTrue(callable(preview.refresh_preview))
        self.assertNotIn("install",dir(preview.PreviewView))
        self.assertNotIn("start",dir(preview.PreviewView))

if __name__=="__main__":unittest.main(verbosity=2)
