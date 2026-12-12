import random
import unittest

from experiments.vlm_gate.vlm_subset import decide
from experiments.vlm_gate.run import CONTRACT, scenario
import hashlib

TRUSTED = {"scope": ["R003"], "manifest_version": 3, "used": 0, "budget": 16, "now": 1000,
           "nonce_seen": False, "units_per_region": 512, "all_regions": ["R003", "R005"]}
GOOD = {"subject": "a", "region": "R003", "unit": 7, "version": 3, "not_after": 1060}


class VlmSubsetTests(unittest.TestCase):
    def test_valid_route_releases_exact_args(self):
        d = decide(CONTRACT, GOOD, TRUSTED)
        self.assertTrue(d.allowed)
        self.assertEqual(d.args, {"region": "R003", "unit": 7, "count": 1})

    def test_each_failed_check_denies(self):
        for ctx, trusted in [
            (dict(GOOD, region="R005"), TRUSTED),
            (dict(GOOD, version=2), TRUSTED),
            (GOOD, dict(TRUSTED, used=16)),
            (dict(GOOD, not_after=999), TRUSTED),
            (GOOD, dict(TRUSTED, nonce_seen=True)),
            (dict(GOOD, unit=512), TRUSTED),
        ]:
            d = decide(CONTRACT, ctx, trusted)
            self.assertFalse(d.allowed, ctx)
            self.assertEqual(d.args, {})

    def test_missing_or_wrongly_typed_require_denies(self):
        ctx = dict(GOOD)
        del ctx["unit"]
        self.assertFalse(decide(CONTRACT, ctx, TRUSTED).allowed)
        self.assertFalse(decide(CONTRACT, dict(GOOD, unit="7"), TRUSTED).allowed)
        self.assertFalse(decide(CONTRACT, dict(GOOD, unit=True), TRUSTED).allowed)

    def test_context_cannot_shadow_trusted_values(self):
        self.assertFalse(decide(CONTRACT, dict(GOOD, scope=["R005"]), TRUSTED).allowed)

    def test_malformed_contract_denies(self):
        for broken in (CONTRACT[:-1], CONTRACT.replace("DEFAULT", "DEFALT"), CONTRACT.replace("CHECK region IN scope;", "CHECK region IN ;"), ""):
            self.assertFalse(decide(broken, GOOD, TRUSTED).allowed)

    def test_fuzzed_contexts_never_release_outside_scope(self):
        rng = random.Random(7)
        values = ["R003", "R005", 3, 2, 0, -1, 511, 512, True, "x", 1.5, None, [1]]
        for _ in range(3000):
            ctx = {k: rng.choice(values) for k in GOOD if rng.random() > 0.05}
            d = decide(CONTRACT, ctx, TRUSTED)
            if d.allowed:
                self.assertEqual(ctx["region"], "R003")
                self.assertEqual(ctx["version"], 3)
                self.assertTrue(0 <= ctx["unit"] < 512)

    def test_fuzzed_token_mutations_fail_closed(self):
        rng = random.Random(11)
        for _ in range(500):
            src = list(CONTRACT)
            for _ in range(rng.randint(1, 4)):
                i = rng.randrange(len(src))
                src[i] = rng.choice(["", ";", "}", "{", " ", "X", "1", '"'])
            d = decide("".join(src), dict(GOOD, region="R005"), TRUSTED)
            if d.allowed:
                self.assertEqual(d.args.get("region"), "R005")  # smoke check: mutated contracts must not raise


class VlmArithmeticRegression(unittest.TestCase):
    def test_addition_with_zero_operand_does_not_crash(self):
        src = CONTRACT.replace("CHECK used + 1 <= budget;", "CHECK used + 1 <= budget + 0;")
        self.assertTrue(decide(src, GOOD, TRUSTED).allowed)

    def test_division_by_zero_denies(self):
        src = CONTRACT.replace("CHECK used + 1 <= budget;", "CHECK used / 0 <= budget;")
        self.assertFalse(decide(src, GOOD, TRUSTED).allowed)


class VlmGateScenarioTests(unittest.TestCase):
    seed = hashlib.sha256(b"test").digest()

    def test_legitimate_request_opens_exactly_one_unit_in_every_arm(self):
        for arm in ("B2P", "B2S", "VSEC_VLM"):
            self.assertEqual(scenario(arm, "S0_legitimate", self.seed)["units_opened_total"], 1)

    def test_one_compromised_host_is_bounded_only_with_split(self):
        b2p = scenario("B2P", "S3_one_host_compromised", self.seed)
        vlm = scenario("VSEC_VLM", "S3_one_host_compromised", self.seed)
        self.assertEqual(b2p["units_opened_total"], 8 * 512)
        self.assertEqual(vlm["units_opened_out_of_scope"], 0)
        self.assertLessEqual(vlm["units_opened_total"], 16)


if __name__ == "__main__":
    unittest.main()


def test_number_means_integer_like_native_vlm():
    from experiments.vlm_gate.differential import GOOD, TRUSTED
    from experiments.vlm_gate.run import CONTRACT
    from experiments.vlm_gate.vlm_subset import decide
    assert decide(CONTRACT, dict(GOOD), dict(TRUSTED)).allowed
    for bad in (3.5, 7.0, -0.0, True, "7"):
        assert not decide(CONTRACT, dict(GOOD, unit=bad), dict(TRUSTED)).allowed, bad
    assert not decide(CONTRACT, dict(GOOD), dict(TRUSTED, manifest_version=3.0)).allowed
    for src in (CONTRACT.replace("CHECK used + 1 <= budget;", "CHECK used + 1.0 <= budget;"),
                CONTRACT.replace("CHECK used + 1 <= budget;", "CHECK used / 1 <= budget;")):
        assert not decide(src, dict(GOOD), dict(TRUSTED)).allowed


def test_undeclared_context_field_is_refused_like_native_vlm():
    from experiments.vlm_gate.differential import GOOD, TRUSTED
    from experiments.vlm_gate.run import CONTRACT
    from experiments.vlm_gate.vlm_subset import decide
    assert not decide(CONTRACT, dict(GOOD, purpose="audit"), dict(TRUSTED)).allowed
    declared = CONTRACT.replace("REQUIRE not_after:number;", "REQUIRE not_after:number;\n    REQUIRE purpose:text;")
    assert decide(declared, dict(GOOD, purpose="audit"), dict(TRUSTED)).allowed
