import hashlib
import importlib.util
import unittest
from dataclasses import replace

HAS_CRYPTOGRAPHY = importlib.util.find_spec("cryptography") is not None

if HAS_CRYPTOGRAPHY:
    from cryptography.exceptions import InvalidTag
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM

    from experiments.three_path.fixture import REGION_SIZE, REGIONS, generate, oracle, query_manifest
    from experiments.three_path.paths import CHUNK_RECORDS, PathA, PathB
    from experiments.three_path.run import run, run_path
    from experiments.three_path.scoped import (
        EXTRACTION_CODE, EXTRACTION_MEASUREMENT, KEY_SCOPES, PLACEMENTS, Custodian, PathBScoped,
        condition_checks, default_contract, key_compromise, placement_comparison,
    )

SMALL = 512


@unittest.skipUnless(HAS_CRYPTOGRAPHY, "the scoped reference requires the cryptography package")
class ScopedReferenceTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.fixture = generate(count=SMALL)
        cls.queries = query_manifest(cls.fixture)
        cls.expected = oracle(cls.fixture, cls.queries)
        cls.first = next(q for q in cls.queries if q.case == "authorized_hit")
        cls.checks = condition_checks(cls.fixture)["checks"]

    def region_size(self, region):
        return sum(record[:REGION_SIZE].decode() == region for record in self.fixture.records)

    def test_every_variant_matches_the_same_expected_answers(self):
        for key_scope in KEY_SCOPES:
            embedded = PathBScoped(self.fixture, key_scope=key_scope)
            for variant in (embedded, embedded.with_placement("external")):
                with self.subTest(variant=variant.name):
                    summary, _ = run_path(variant, self.queries, self.expected, zeroize=True)
                    self.assertTrue(summary["agreement_with_expected"], summary["mismatches"])

    def test_placements_share_ciphertext_index_and_response(self):
        report = placement_comparison(self.fixture)
        for key_scope in KEY_SCOPES:
            with self.subTest(key_scope=key_scope):
                rows = report[key_scope]["placements"]
                self.assertTrue(report[key_scope]["identical_ciphertext_and_index"])
                self.assertEqual(rows["embedded"]["response_sha256"], rows["external"]["response_sha256"])
                self.assertGreater(rows["embedded"]["embedded_policy_bytes_read"], 0)
                self.assertEqual(rows["embedded"]["external_policy_bytes_read"], 0)
                self.assertGreater(rows["external"]["external_policy_bytes_read"], 0)
                self.assertEqual(rows["external"]["embedded_policy_bytes_read"], 0)

    def test_one_leaked_key_opens_only_its_domain(self):
        self.assertEqual(key_compromise(PathA(self.fixture))["records_readable"], SMALL)
        self.assertEqual(key_compromise(PathB(self.fixture))["records_readable"], SMALL)
        chunk = key_compromise(PathBScoped(self.fixture, key_scope="chunk"))
        self.assertEqual((chunk["units_opened"], chunk["records_readable"]), (1, CHUNK_RECORDS))
        region = key_compromise(PathBScoped(self.fixture, key_scope="region"))
        self.assertEqual(region["regions_readable"], 1)
        self.assertEqual(region["records_readable"], self.region_size(REGIONS[0]))

    def test_a_region_key_fails_on_another_region(self):
        path = PathBScoped(self.fixture, key_scope="region")
        key = path.compromised_key(0)
        other = next(index for index, label in enumerate(path.labels) if label != path.labels[0])
        _, nonce, aad, sealed = path.sealed_units()[other]
        with self.assertRaises(InvalidTag):
            AESGCM(key).decrypt(nonce, sealed, aad)

    def test_contract_failures_refuse_before_index_and_payload(self):
        refused = {
            "contract_modified_in_container": "contract_invalid",
            "authentic_contract_of_other_container": "contract_binding",
            "window_expired_custodian_clock": "contract_expired",
            "region_outside_contract": "contract_scope",
        }
        for name, status in refused.items():
            with self.subTest(check=name):
                self.assertEqual(self.checks[name]["status"], status)
                self.assertEqual(self.checks[name]["index_bytes_read"], 0)
                self.assertEqual(self.checks[name]["ciphertext_bytes_submitted"], 0)
                self.assertEqual(self.checks[name]["returned_bytes"], 0)

    def test_half_open_window_on_the_custodian_clock_for_both_placements(self):
        expected = {99: "contract_not_yet_valid", 100: "ok", 199: "ok", 200: "contract_expired"}
        for placement in PLACEMENTS:
            for trusted_now, status in expected.items():
                with self.subTest(placement=placement, time=trusted_now):
                    outcome = self.checks[f"window_{placement}_trusted_time_{trusted_now}"]
                    self.assertEqual(outcome["status"], status)
                    if status != "ok":
                        self.assertEqual(outcome["ciphertext_bytes_submitted"], 0)

    def test_presence_and_attestation_failures_decrypt_nothing(self):
        refused = {
            "presence_missing": "presence_missing",
            "presence_replayed_same_action": "presence_replayed_or_unknown",
            "presence_for_other_action": "presence_wrong_action",
            "attestation_modified_code": "attestation_measurement_mismatch",
            "attestation_missing": "attestation_missing",
            "attestation_signed_by_untrusted_key": "attestation_invalid",
            "attestation_replayed_same_action": "attestation_replayed_or_unknown",
            "attestation_for_other_action": "attestation_wrong_action",
        }
        self.assertEqual(self.checks["control_valid_contract"]["status"], "ok")
        for name, status in refused.items():
            with self.subTest(check=name):
                self.assertEqual(self.checks[name]["status"], status)
                self.assertEqual(self.checks[name]["ciphertext_bytes_submitted"], 0)
                self.assertEqual(self.checks[name]["returned_bytes"], 0)

    def test_a_claimed_local_time_reopens_an_expired_window(self):
        self.assertEqual(self.checks["window_expired_but_local_time_claimed"]["status"], "ok")
        self.assertEqual(self.checks["path_B_scope_with_claimed_local_time"]["status"], "ok")

    def test_trusted_time_replaces_the_request_time_for_the_request_scope_too(self):
        path = PathBScoped(self.fixture, custodian=Custodian(clock=lambda: 5000))
        stale_scope = replace(self.first, at=100)
        self.assertEqual(path.query(stale_scope).status, "denied")

    def test_attested_measurement_matches_the_extraction_code(self):
        self.assertEqual(hashlib.sha256(EXTRACTION_CODE).hexdigest(), EXTRACTION_MEASUREMENT)
        self.assertEqual(default_contract(self.fixture).code_sha256, EXTRACTION_MEASUREMENT)

    def test_report_lists_all_variants_without_key_material(self):
        report = run(records=2048, speed=False)
        names = {f"B_scoped_{k}_{p}" for k in KEY_SCOPES for p in PLACEMENTS}
        self.assertTrue(names <= set(report["paths"]))
        for entry in report["key_compromise_one_key"].values():
            self.assertEqual(set(entry), {"units", "units_opened", "records_readable", "regions_readable"})


if __name__ == "__main__":
    unittest.main()
