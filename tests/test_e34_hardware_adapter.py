"""Offline integration checks against the real E34 client, roles and reader."""
import json
from pathlib import Path
import tempfile
import unittest

from fido2.client import ClientError
from experiments.approval_binding import hardware as hw
from experiments.approval_binding.authenticator import SoftwareAuthenticator


class FixtureClient:
    def __init__(self, algorithm="ES256", *, stop=None):
        self.device = SoftwareAuthenticator(hw.e34.RP_ID, hw.e34.ORIGIN, algorithm)
        if stop in ("equal counter", "lower counter"):
            self.device.counter = 7
        self.stop = stop

    def make_credential(self, options):
        if self.stop == "absent":
            raise ClientError.ERR.DEVICE_INELIGIBLE()
        assert options.authenticator_selection.user_verification == "required"
        assert options.authenticator_selection.authenticator_attachment == "cross-platform"
        return self.device.make_credential(options.challenge)

    def get_assertion(self, options):
        if self.stop == "cancel":
            raise ClientError.ERR.TIMEOUT()
        assert options.allow_credentials[0].id == self.device.credential_id
        assert options.user_verification == "required" and options.hints == ["security-key"]
        record_hash = b"x"*32 if self.stop == "different challenge" else options.challenge
        response = self.device.get_assertion(record_hash, user_verified=self.stop != "no UV",
                                             counter={"zero counter": 0, "equal counter": 7,
                                                      "lower counter": 6}.get(self.stop))

        class Selection:
            def get_response(self, index):
                assert index == 0
                return response
        return Selection()


class HardwarePath(unittest.TestCase):
    def trial(self, algorithm="ES256", client=None, confirm=True):
        with tempfile.TemporaryDirectory() as tmp:
            ok = hw.execute("software-test-double", algorithm, Path(tmp),
                            lambda: client or FixtureClient(algorithm), lambda: confirm)
            run = next(Path(tmp).iterdir())
            report = json.loads((run/"stdout.json").read_bytes())
            self.assertEqual(ok, report["passed"])
            return report

    def test_release(self):
        for alg in ("ES256", "ML-DSA-65"):
            with self.subTest(alg=alg):
                report = self.trial(alg)
                self.assertTrue(report["passed"], report.get("error"))
                self.assertEqual(report["counter"]["status"], "increased")
                self.assertEqual(len(report["lookups"]), 8)
                self.assertEqual(sum(r["readable"] for r in report["lookups"]), 3)
                for changes in ({"fields":["amount"]},{"destination_sha256":"0"*64}):
                    from fido2.webauthn import RegistrationResponse
                    reg = RegistrationResponse.from_dict(report["registration_response"])
                    verifier = hw.e34.ApprovalVerifier(bytes(reg.response.attestation_object.auth_data.credential_data))
                    self.assertFalse(verifier.check(report["record"] | changes, report["assertion_response"])[0])

    def test_unavailable_or_invalid(self):
        for stop in ("absent","cancel","different challenge","no UV","zero counter"):
            with self.subTest(stop=stop):
                r = self.trial(client=FixtureClient(stop=stop))
                self.assertFalse(r["passed"])
                self.assertFalse(any(row["shares"] for row in r["lookups"]))
                self.assertIn("error",r)

    def test_operator_cancels(self):
        r = self.trial(confirm=False)
        self.assertFalse(r["passed"])
        self.assertEqual(r["phase"], "approval")
        self.assertNotIn("assertion_response", r)

    def test_recorded_counter_deviations(self):
        for stop, initial, observed, status in (
            ("zero counter", 0, 0, "counter_unavailable"),
            ("equal counter", 7, 7, "counter_not_increasing"),
            ("lower counter", 7, 6, "counter_not_increasing"),
        ):
            with self.subTest(stop=stop):
                r = self.trial(client=FixtureClient(stop=stop))
                self.assertFalse(r["passed"])
                self.assertEqual(r["counter"], dict(registration=initial, assertion=observed,
                                 approval_id=r["record"]["approval_id"], status=status))
                self.assertEqual(r["phase"], "counter check")
                self.assertEqual([x["shares"] for x in r["lookups"]], [0])

    def test_algorithm_mismatch(self):
        r = self.trial("ML-DSA-65", FixtureClient("ES256"))
        self.assertFalse(r["passed"])
        self.assertIn("algorithm", r["error"])


if __name__ == "__main__":
    unittest.main()
