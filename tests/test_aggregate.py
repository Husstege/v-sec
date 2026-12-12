import hashlib
import unittest

from experiments.aggregate.run import Arm, Sealed, Span, build_fixture, projection_cells, small_cells, workloads, SCOPE


class AggregateTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.records = build_fixture(20261205)
        cls.sealed = Sealed(cls.records, hashlib.sha256(b"t").digest())
        cls.wl = workloads(cls.sealed, cls.records)

    def run_arm(self, name, workload):
        arm = Arm(name, self.sealed)
        subj = arm.new_subject()
        for q in self.wl[workload]:
            arm.ask(subj, q)
        return subj, arm.inference(subj)

    def test_differencing_isolates_cells_without_guard(self):
        r = SCOPE[0]
        span = Span()
        for name in (f"{r}/m01", f"{r}/basic/m01", f"{r}/pro/m01"):
            span = span.add(projection_cells(name))
        self.assertTrue(span.determines((r, "enterprise", "m01")))

    def test_unguarded_projections_reveal_single_records(self):
        _, inf = self.run_arm("B2_AGG", "W2_differencing")
        self.assertGreater(inf["single_record_cells_determined"], 0)

    def test_guarded_arms_reveal_no_small_cell(self):
        for arm in ("B2_REC_GUARD", "B2_AGG_GUARD", "VSEC_PROJ"):
            for w in ("W1_dashboard", "W2_differencing"):
                _, inf = self.run_arm(arm, w)
                self.assertEqual(inf["small_cells_determined"], 0, (arm, w))

    def test_answers_are_correct_and_projection_arms_decrypt_no_records(self):
        for arm in ("B2_AGG", "B2_AGG_GUARD", "VSEC_PROJ"):
            subj, _ = self.run_arm(arm, "W1_dashboard")
            self.assertEqual(subj["correct"], subj["answered"])
            self.assertEqual(subj["decrypted_records"], 0)

    def test_the_contract_decides_the_release_in_vsec_proj(self):
        from experiments.aggregate.run import BUDGET, K, MANIFEST_VERSION, MAX_GROUP, catalog
        from experiments.vlm_gate import release_json as rj
        self.assertEqual(rj.EVALUATOR, "json")
        arm = Arm("VSEC_PROJ", self.sealed)                    # the pinned contract: agrees with the Python guard
        subj = arm.new_subject()
        for q in self.wl["W2_differencing"]:
            arm.ask(subj, q)
        self.assertGreater(arm.contract_decisions, 0)
        self.assertEqual(arm.contract_disagreements, [])
        self.assertEqual(arm.inference(subj)["small_cells_determined"], 0)

        arm = Arm("VSEC_PROJ", self.sealed)                    # a contract without the differencing check
        arm.json_contract = rj.aggregate_contract(SCOPE, MANIFEST_VERSION, BUDGET, catalog(), K, MAX_GROUP,
                                                  check_isolation=False)
        subj = arm.new_subject()
        for q in self.wl["W2_differencing"]:
            arm.ask(subj, q)
        self.assertGreater(arm.inference(subj)["small_cells_determined"], 0)     # the contract's answer stood
        self.assertTrue(arm.contract_disagreements)
        self.assertTrue(all(d["contract_allowed"] and d["python_reason"] == "differencing"
                            for d in arm.contract_disagreements))

        arm = Arm("VSEC_PROJ", self.sealed)                    # a contract for another scope refuses everything
        arm.json_contract = rj.aggregate_contract(["R000"], MANIFEST_VERSION, BUDGET, catalog(), K, MAX_GROUP)
        subj = arm.new_subject()
        for q in self.wl["W1_dashboard"]:
            arm.ask(subj, q)
        self.assertEqual(subj["answered"], 0)
        self.assertIn("contract_denied", subj["refusals"])

    def test_small_cells_exist_in_scope(self):
        self.assertTrue(any(c[0] in SCOPE for c in small_cells(self.sealed)))


if __name__ == "__main__":
    unittest.main()
