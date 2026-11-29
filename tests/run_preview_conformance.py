"""Run Registry #8 actual integration suite against BYTE-EXACT relocated client.

Producer/build/ledger code is imported here solely to generate test inputs.
The separate consumer-only process proves the import boundary.
"""
import sys
import unittest
from rgd_module_manager import preview_client
from rgd_module_manager.preview import refresh_preview

# Existing tests import the old location; substitute exact relocated module.
sys.modules["tools.catalog_preview_client"]=preview_client
import test_catalog_preview as upstream
from tools.review_trusted_candidate import MemoryMetadata,BASE

class ManagerViewTests(upstream.AdmissionTests):
    def test_wrapper_exact_selection_and_defensive_view(self):
        self.reserve();raw=self.view()
        view=refresh_preview(catalog_raw=raw,catalog_id=upstream.CAT,ledger_id=self.lid,
             cache_dir=self.reader_cache,metadata_base_url=BASE,
             fetcher=MemoryMetadata(upstream.preview_metadata(self.catalog,raw,2)),
             bootstrap=self.catalog.bootstrap,prior_raw=None)
        self.assertEqual(view.retained_bytes,raw)
        original=view.select(*self.key)
        catalog=view.catalog()
        self.assertFalse(catalog["installable"])
        catalog["catalog"]["entries"].clear()
        self.assertEqual(view.select(*self.key),original)
        original["display_name"]="mutated client"
        self.assertNotEqual(view.select(*self.key)["display_name"],original["display_name"])
        self.assertTrue(view.verify_artifact(*self.key,self.inputs["artifact_bytes"]["wheel"])["bytes_match"])
        with self.assertRaises(upstream.AdmissionError):view.verify_artifact(*self.key,b"not wheel")

if __name__=="__main__":
    suite=unittest.defaultTestLoader.loadTestsFromTestCase(upstream.AdmissionTests)
    suite.addTest(ManagerViewTests("test_wrapper_exact_selection_and_defensive_view"))
    result=unittest.TextTestRunner(verbosity=2).run(suite)
    raise SystemExit(0 if result.wasSuccessful() else 1)
