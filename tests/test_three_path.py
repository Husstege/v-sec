import importlib.util
import unittest

HAS_CRYPTOGRAPHY = importlib.util.find_spec("cryptography") is not None

if HAS_CRYPTOGRAPHY:
    from experiments.three_path.fixture import RECORD_SIZE, generate, oracle, query_manifest
    from experiments.three_path.instrumentation import BufferTracker
    from experiments.three_path.membership import run_membership
    from experiments.three_path.paths import CHUNK_RECORDS, PathA, PathB
    from experiments.three_path.run import run, run_path

SMALL = 512


@unittest.skipUnless(HAS_CRYPTOGRAPHY, "the three-path harness requires the cryptography package")
class ThreePathTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = generate(count=SMALL)
        cls.queries = query_manifest(cls.fixture)
        cls.expected = oracle(cls.fixture, cls.queries)
        cls.path_a = PathA(cls.fixture)
        cls.path_b = PathB(cls.fixture)

    def first(self, case):
        return next(q for q in self.queries if q.case == case)

    def test_fixture_is_deterministic(self):
        again = generate(count=SMALL)
        self.assertEqual(self.fixture.digest(), again.digest())
        self.assertEqual(query_manifest(again), self.queries)

    def test_both_paths_match_the_single_expected_answer_set(self):
        for path in (self.path_a, self.path_b):
            summary, _ = run_path(path, self.queries, self.expected, zeroize=True)
            self.assertTrue(summary["agreement_with_expected"], summary["mismatches"])

    def test_denied_and_stale_requests_decrypt_nothing(self):
        for case in ("denied_out_of_scope", "denied_expired_scope", "stale_version"):
            for path in (self.path_a, self.path_b):
                counters = path.query(self.first(case)).counters
                self.assertEqual(counters.source_bytes_read, 0)
                self.assertEqual(counters.ciphertext_bytes_submitted, 0)
                self.assertEqual(counters.peak_readable_markers, 0)

    def test_full_file_control_exposes_every_marker(self):
        result = self.path_a.query(self.first("authorized_hit"))
        self.assertEqual(result.counters.full_source_decryptions, 1)
        self.assertEqual(result.counters.peak_readable_markers, SMALL)
        self.assertEqual(result.counters.authenticated_plaintext_bytes, SMALL * RECORD_SIZE)

    def test_chunked_path_exposes_one_chunk_and_misses_decrypt_nothing(self):
        hit = self.path_b.query(self.first("authorized_hit")).counters
        self.assertEqual(hit.ciphertext_bytes_submitted, CHUNK_RECORDS * RECORD_SIZE)
        self.assertEqual(hit.peak_readable_markers, CHUNK_RECORDS)
        self.assertEqual(hit.full_source_decryptions, 0)
        self.assertEqual(hit.returned_markers, 1)
        miss = self.path_b.query(self.first("authorized_miss_unknown_id")).counters
        self.assertEqual(miss.ciphertext_bytes_submitted, 0)
        self.assertGreater(miss.index_bytes_read, 0)

    def test_single_chunk_covering_source_counts_as_full_decrypt(self):
        fixture = generate(count=16)
        query = next(query for query in query_manifest(fixture) if query.case == "authorized_hit")
        result = PathB(fixture).query(query)
        self.assertEqual(result.status, "ok")
        self.assertEqual(result.counters.full_source_decryptions, 1)
        self.assertEqual(result.counters.authenticated_plaintext_bytes, len(fixture.plaintext))

    def test_encrypted_fixtures_use_independent_keys(self):
        self.assertNotEqual(self.path_a.key, PathA(self.fixture).key)
        self.assertNotEqual(self.path_b.key, PathB(self.fixture).key)
        self.assertNotEqual(self.path_a.key, self.path_b.key)

    def test_ab_only_report_keeps_shared_fixture_and_oracle(self):
        report = run(records=64, ab_only=True)
        self.assertEqual(report["fixture"]["queries"], len(self.queries))
        self.assertNotIn("membership_signal_regression", report)
        self.assertEqual(len(report["paths"]), 2)
        self.assertTrue(all(path["agreement_with_expected"] for path in report["paths"].values()))

    def test_residual_scan_detects_unzeroized_buffers(self):
        query = self.first("authorized_hit")
        for path in (self.path_a, self.path_b):
            self.assertEqual(path.query(query, BufferTracker(zeroize=True)).counters.residual_markers, 0)
            self.assertGreater(path.query(query, BufferTracker(zeroize=False)).counters.residual_markers, 0)

    def test_tampered_ciphertext_yields_no_output(self):
        query = self.first("authorized_hit")
        tampered_a = PathA(self.fixture)
        tampered_a.store.flip_byte("A/source", 0)
        tampered_b = PathB(self.fixture)
        for offset, _ in tampered_b.offsets:
            tampered_b.store.flip_byte("B/source", offset)
        for path in (tampered_a, tampered_b):
            result = path.query(query)
            self.assertEqual(result.status, "integrity_error")
            self.assertEqual(result.response, b"")
            self.assertEqual(result.counters.authentication_failures, 1)
            self.assertEqual(result.counters.authenticated_plaintext_bytes, 0)
            self.assertEqual(result.counters.residual_markers, 0)

    def test_membership_regression_detects_only_the_positive_control(self):
        report = run_membership(generate(count=2048))
        before = report["variants"]["before_routing"]
        after = report["variants"]["after_routing"]
        self.assertFalse(before["status_signal"])
        self.assertFalse(before["index_counter_signal"])
        self.assertTrue(after["status_signal"])
        self.assertEqual(before["protected_payload_bytes_released"], 0)
        self.assertEqual(after["protected_payload_bytes_released"], 0)
        self.assertNotIn("identifiers", report)


if __name__ == "__main__":
    unittest.main()
