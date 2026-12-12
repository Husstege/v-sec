import unittest

from experiments.three_path import count_hiding
from experiments.three_path.count_hiding import CountContainer, run_count_proof

COUNTS = (700, 900, 1024)


class CountProofTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = run_count_proof(counts=COUNTS)
        cls.variants = cls.report["variants"]

    def test_every_variant_routes_without_error(self):
        for name, variant in self.variants.items():
            with self.subTest(variant=name):
                self.assertEqual(variant["routing_errors"], 0)

    def test_unpadded_containers_reveal_the_exact_count_several_ways(self):
        for name in ("plaintext_index", "keyed_tokens_unpadded"):
            with self.subTest(variant=name):
                self.assertEqual(self.variants[name]["exact_counts_recovered"], len(COUNTS))
                for case in self.variants[name]["cases"]:
                    self.assertEqual(case["observables"]["metadata"], case["records"])
                    self.assertEqual(case["observables"]["index_entries"], case["records"])
                    self.assertEqual(case["observables"]["source_layout"], case["records"])

    def test_naive_padding_is_caught_by_the_positive_control(self):
        self.assertEqual(self.variants["keyed_tokens_naive_padding"]["exact_counts_recovered"], len(COUNTS))

    def test_padding_leaves_only_the_bucket(self):
        for name in ("keyed_tokens_padded", "keyed_bloom_padded"):
            with self.subTest(variant=name):
                for case in self.variants[name]["cases"]:
                    self.assertGreaterEqual(case["observer_estimate"], 1000)
                self.assertEqual(self.variants[name]["distinguishable_groups"], 1)

    def test_a_bloom_screen_with_real_entries_only_leaks_the_count(self):
        cases = self.variants["keyed_bloom_real_entries_only"]["cases"]
        self.assertTrue(all(abs(c["observer_estimate"] - c["records"]) < 60 for c in cases))
        self.assertEqual(self.variants["keyed_bloom_real_entries_only"]["distinguishable_groups"], len(COUNTS))

    def test_path_c_hook_adds_a_variant(self):
        count_hiding.COUNT_UNDER_TEST = lambda fixture: CountContainer(fixture, "candidate", keyed=True, pad=True)
        try:
            report = run_count_proof(counts=COUNTS[:1])
        finally:
            count_hiding.COUNT_UNDER_TEST = None
        self.assertEqual(report["path_C"], "connected")
        self.assertIn("candidate", report["variants"])


if __name__ == "__main__":
    unittest.main()
