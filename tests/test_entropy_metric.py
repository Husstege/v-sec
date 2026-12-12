import unittest

from tools.byte_statistics import byte_statistics


class ByteEntropyTests(unittest.TestCase):
    def test_constant_bytes(self):
        metrics = byte_statistics(bytes(1024))
        self.assertEqual(metrics["shannon_bits_per_byte"], 0.0)
        self.assertEqual(metrics["pearson_chi_square"], 261120.0)

    def test_uniform_byte_values(self):
        metrics = byte_statistics(bytes(range(256)) * 8)
        self.assertEqual(metrics["shannon_bits_per_byte"], 8.0)
        self.assertEqual(metrics["pearson_chi_square"], 0.0)

    def test_two_unequal_frequencies(self):
        metrics = byte_statistics(bytes([0, 0, 0, 255]))
        self.assertAlmostEqual(metrics["shannon_bits_per_byte"], 0.8112781245)


if __name__ == "__main__":
    unittest.main()
