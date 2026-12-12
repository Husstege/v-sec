import importlib.util
import unittest
from pathlib import Path
from unittest.mock import Mock, patch


HAS_CRYPTOGRAPHY = importlib.util.find_spec("cryptography") is not None

if HAS_CRYPTOGRAPHY:
    from experiments.three_path.fixture import generate, query_manifest
    from experiments.three_path.instrumentation import QueryCounters
    from experiments.three_path.positive_bloom_compare import FixtureBloom, PositiveBloomActivation
    from experiments.three_path.scoped import PathBScoped


@unittest.skipUnless(HAS_CRYPTOGRAPHY, "the native index experiment requires cryptography")
class PositiveBloomComparisonTests(unittest.TestCase):
    def setUp(self):
        self.fixture = generate(count=256)
        self.queries = query_manifest(self.fixture)
        self.reference = PathBScoped(self.fixture, key_scope="region")

    def test_synthetic_members_are_never_filtered_out(self):
        keys = [b"R000999000000001", b"R000999000000002"]
        bloom = FixtureBloom(keys)
        for key in keys:
            counters = QueryCounters()
            self.assertTrue(bloom.candidate(key, counters))
            self.assertEqual(counters.index_bytes_read, 7)

    def test_denial_precedes_bloom_and_native_lookup(self):
        query = next(query for query in self.queries if query.case == "denied_out_of_scope")
        route = PositiveBloomActivation(self.reference, self.fixture.records, Path("unused"))
        route.runner = Mock(side_effect=AssertionError("denied query reached the native bridge"))
        result = route.query(query)
        self.assertEqual(result.status, "denied")
        self.assertIsNone(result.details["bloom_candidate"])
        self.assertEqual(result.counters.index_bytes_read, 0)
        route.runner.assert_not_called()

    def test_forced_candidate_exact_miss_does_not_open_payload(self):
        query = next(query for query in self.queries if query.case == "authorized_miss_unknown_id")
        route = PositiveBloomActivation(self.reference, self.fixture.records, Path("unused"), all_candidates=True)
        route.lookup_index = Mock(return_value={
            "location": None, "index_bytes_read": 250, "authenticated_plaintext_bytes": 100,
            "peak_tracked_plaintext_bytes": 150, "peak_readable_markers": 0,
        })
        route.runner = Mock(side_effect=AssertionError("exact miss reached payload activation"))
        with patch.object(self.reference, "_lookup", side_effect=AssertionError("C called the B index")):
            result = route.query(query)
        self.assertEqual(result.status, "not_found")
        self.assertTrue(result.details["bloom_candidate"])
        self.assertTrue(result.details["native_exact_lookup"])
        self.assertFalse(result.details["native_exact_result"])
        self.assertEqual(result.counters.authenticated_plaintext_bytes, 100)
        self.assertEqual(result.counters.source_bytes_read, 0)
        self.assertEqual(result.response, b"")
        route.lookup_index.assert_called_once()
        route.runner.assert_not_called()


if __name__ == "__main__":
    unittest.main()
