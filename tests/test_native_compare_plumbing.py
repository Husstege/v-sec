import base64
import importlib.util
import json
import unittest
from types import SimpleNamespace

HAS_CRYPTOGRAPHY = importlib.util.find_spec("cryptography") is not None

if HAS_CRYPTOGRAPHY:
    from experiments.three_path.fixture import RECORD_SIZE
    from experiments.three_path.native_compare import run


def fake_bridge(calls):
    """Stands in for the .NET bridge: returns the requested record and plausible counters."""

    def runner(command, input, **_):
        request = json.loads(input)
        chunk = base64.b64decode(request["fixture_chunk"])
        start = request["slot"] * RECORD_SIZE
        calls.append(len(base64.b64decode(request["scope_key"])))
        return SimpleNamespace(stdout=json.dumps({
            "response": base64.b64encode(chunk[start : start + RECORD_SIZE]).decode(),
            "source_bytes_read": len(chunk) + 16, "ciphertext_bytes_submitted": len(chunk),
            "plaintext_bytes_written": len(chunk), "authenticated_plaintext_bytes": len(chunk),
            "peak_tracked_plaintext_bytes": len(chunk), "peak_readable_markers": len(chunk) // RECORD_SIZE,
            "residual_markers": 0,
        }))

    return runner


@unittest.skipUnless(HAS_CRYPTOGRAPHY, "the native comparison plumbing requires the cryptography package")
class NativeComparePlumbingTests(unittest.TestCase):
    def test_both_arms_share_admission_and_agree_with_the_oracle(self):
        calls = []
        result = run(bridge=None, runner=fake_bridge(calls), count=512)
        hits = [case for case in result["cases"] if case["case"] == "authorized_hit"]
        self.assertEqual(len(calls), len(hits))
        self.assertTrue(all(size == 32 for size in calls))
        for case in result["cases"]:
            baseline, native = case["paths"]["B_scoped"], case["paths"]["C_native_activation_only"]
            self.assertEqual(baseline["status"], native["status"])
            self.assertEqual(baseline["response_sha256"], native["response_sha256"])
            self.assertEqual(baseline["embedded_policy_bytes_read"], native["embedded_policy_bytes_read"])


if __name__ == "__main__":
    unittest.main()
