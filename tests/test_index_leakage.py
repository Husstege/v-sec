import json
import unittest

from experiments.three_path import index_leakage
from experiments.three_path.fixture import generate
from experiments.three_path.index_leakage import PlaintextSorted, run_index_proof
from experiments.three_path.membership import membership_manifest


class IndexProofTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = generate(count=2048)
        cls.report = run_index_proof(cls.fixture)
        cls.variants = cls.report["variants"]

    def without_keys(self, name):
        return self.variants[name]["offline_membership_without_keys"]

    def test_every_reference_index_routes_like_path_b(self):
        for name, variant in self.variants.items():
            with self.subTest(index=name):
                self.assertEqual(variant["routing"]["routing_errors"], 0)
                self.assertGreater(variant["routing"]["probes"], len(self.fixture.records))

    def test_plaintext_index_reveals_every_key_and_member(self):
        self.assertEqual(self.variants["plaintext_sorted"]["observer_enumerable_keys"], len(self.fixture.records))
        self.assertEqual(self.without_keys("plaintext_sorted")["advantage"], 1.0)

    def test_keyed_tokens_hide_membership_until_the_index_key_leaks(self):
        self.assertEqual(self.without_keys("keyed_tokens")["identifiers_testable"], 0)
        self.assertEqual(self.without_keys("keyed_tokens")["advantage"], 0.0)
        self.assertEqual(self.variants["keyed_tokens"]["offline_membership_with_leaked_index_key"]["advantage"], 1.0)

    def test_an_unkeyed_bloom_screen_undoes_keyed_tokens(self):
        self.assertEqual(self.without_keys("unkeyed_bloom_keyed_tokens")["members_recovered"], 100)
        self.assertEqual(self.without_keys("keyed_bloom_keyed_tokens")["identifiers_testable"], 0)

    def test_every_variant_reveals_the_entry_count(self):
        for name, variant in self.variants.items():
            with self.subTest(index=name):
                self.assertAlmostEqual(variant["observer_estimated_entries"], len(self.fixture.records), delta=1)

    def test_report_contains_no_identifiers(self):
        dumped = json.dumps(self.report)
        for identifier, _ in membership_manifest(self.fixture):
            self.assertNotIn(identifier, dumped)

    def test_path_c_hook_adds_a_variant(self):
        class Candidate(PlaintextSorted):
            name = "candidate_under_test"

        index_leakage.INDEX_UNDER_TEST = Candidate
        try:
            report = run_index_proof(self.fixture)
        finally:
            index_leakage.INDEX_UNDER_TEST = None
        self.assertEqual(report["path_C"], "connected")
        self.assertIn("candidate_under_test", report["variants"])


if __name__ == "__main__":
    unittest.main()
