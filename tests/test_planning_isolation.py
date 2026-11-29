"""Planning consumer imports only reviewed wire code; no publisher/installer."""
import sys
import unittest
from rgd_module_manager import planning,discovery

class BoundaryTests(unittest.TestCase):
    def test_planning_consumer_has_no_producer_or_legacy_backend_imports(self):
        for name in ("provenance","wheel_inspection","admission","rgd_registry","server",
                     "calibration_passive","tools.release_ledger","tools.project_catalog",
                     "tools.provenance_ledger_authority","rgd_module_manager.legacy"):
            with self.subTest(name=name):
                self.assertFalse(any(k==name or k.startswith(name+".") for k in sys.modules))
        self.assertTrue(callable(planning.open_planning_session))
        for name in ("install","start","stop","execute"):
            self.assertNotIn(name,dir(planning.PlanningSession))

if __name__=="__main__":unittest.main(verbosity=2)
