import unittest

from experiments.fault_injection.run import main  # noqa: F401  (import check)
from experiments.fault_injection import run as fi
from experiments.aggregate.run import Sealed, build_fixture, workloads
import hashlib


class FaultInjectionTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        rec = build_fixture(20261205)
        cls.sealed = Sealed(rec, hashlib.sha256(b"t").digest())
        cls.w2 = workloads(cls.sealed, rec)["W2_differencing"]

    def test_no_fault_leaks_nothing_in_any_arm(self):
        for arm in fi.ARMS:
            self.assertEqual(fi.run_workload(arm, "F0_none", self.w2, self.sealed)["small_cells_determined"], 0)

    def test_omitted_check_fails_open_everywhere(self):
        for arm in fi.ARMS:
            self.assertGreater(fi.run_workload(arm, "F1_check_omitted", self.w2, self.sealed)["small_cells_determined"], 0)

    def test_missing_flag_fails_closed_for_vlm(self):
        r = fi.run_workload("VSEC_VLM", "F2_flag_not_supplied", self.w2, self.sealed)
        self.assertEqual(r["small_cells_determined"], 0)
        self.assertEqual(r["answered"], 0)


if __name__ == "__main__":
    unittest.main()
