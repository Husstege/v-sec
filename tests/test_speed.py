import importlib.util
import unittest

HAS_CRYPTOGRAPHY = importlib.util.find_spec("cryptography") is not None

if HAS_CRYPTOGRAPHY:
    from experiments.three_path.fixture import generate, oracle, query_manifest
    from experiments.three_path.paths import PathB
    from experiments.three_path.run import run_path
    from experiments.three_path.speed import PathBKeyedTokens, run_speed_proof

PATHS = {"A_full_file", "B_indexed_chunked_aead", "B_keyed_tokens", "B_scoped_chunk_embedded", "B_scoped_region_embedded"}


@unittest.skipUnless(HAS_CRYPTOGRAPHY, "the speed proof requires the cryptography package")
class SpeedProofTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.report = run_speed_proof(sizes=(256, 2048), rounds=1)

    def test_every_path_answers_correctly_at_every_size(self):
        for size, rows in self.report["by_size"].items():
            self.assertEqual(set(rows), PATHS)
            for name, row in rows.items():
                with self.subTest(size=size, path=name):
                    self.assertTrue(row["agreement_with_expected"])
                    self.assertGreater(row["hit"]["median_us"], 0)

    def test_full_decryption_is_slowest_at_the_larger_size(self):
        rows = self.report["by_size"]["2048"]
        self.assertGreater(rows["A_full_file"]["hit"]["median_us"], rows["B_indexed_chunked_aead"]["hit"]["median_us"])
        self.assertGreater(rows["B_indexed_chunked_aead"]["hit_speedup_vs_A"], 1)

    def test_keyed_tokens_hide_keys_and_keep_b_counters(self):
        fixture = generate(count=512)
        keyed = PathBKeyedTokens(fixture)
        index = keyed.store._blobs["B/index"]
        self.assertFalse(any(record[:16] in index for record in fixture.records[:64]))
        queries = query_manifest(fixture)
        expected = oracle(fixture, queries)
        _, keyed_rows = run_path(keyed, queries, expected, zeroize=True)
        _, plain_rows = run_path(PathB(fixture), queries, expected, zeroize=True)
        bound = 22 * ((len(fixture.records)).bit_length() + 1)
        for keyed_row, plain_row in zip(keyed_rows, plain_rows):
            keyed_counters, plain_counters = keyed_row["counters"], plain_row["counters"]
            self.assertEqual(keyed_row["response_sha256"], plain_row["response_sha256"])
            for name in plain_counters:
                if name in ("index_bytes_read", "elapsed_ns"):
                    continue
                self.assertEqual(keyed_counters[name], plain_counters[name], (keyed_row["query_id"], name))
            self.assertLessEqual(keyed_counters["index_bytes_read"], bound)

if __name__ == "__main__":
    unittest.main()
