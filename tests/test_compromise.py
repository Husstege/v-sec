from experiments.compromise.run import run_cell


def test_legitimate_workload_no_false_freeze():
    for arm in ("B2", "VSEC_LOG", "VSEC_LOG_VLM"):
        r = run_cell(arm, "S6_legitimate")
        assert r["units_leaked"] == 0 and not r["detected"] and r["legit_served"] == 16


def test_one_compromised_host_reads_nothing_and_is_caught():
    for arm in ("VSEC_LOG", "VSEC_LOG_VLM"):
        r = run_cell(arm, "S1_one_host")
        assert r["units_leaked"] == 0 and r["detected"] and r["freeze_at_attempt"] == 1
    assert run_cell("VSEC_LOG_VLM", "S1_one_host")["evidence"]["third_party_verifiable"]
    assert not run_cell("VSEC_LOG", "S1_one_host")["evidence"]["third_party_verifiable"]


def test_collusion_and_tampered_config_need_replay():
    for s in ("S3_both_hosts_collude", "S5_config_tampered"):
        assert run_cell("VSEC_LOG", s)["units_leaked"] == 8, s
        r = run_cell("VSEC_LOG_VLM", s)
        assert r["units_leaked"] == 0 and r["detected"] and r["evidence"]["third_party_verifiable"], s


def test_log_rewrite_detected():
    for arm in ("VSEC_LOG", "VSEC_LOG_VLM"):
        r = run_cell(arm, "S4_log_rewrite")
        assert r["detected"] and r["evidence"]["kind"].startswith("log_rewrite")


def test_b2_compromise_is_silent():
    r = run_cell("B2", "S1_one_host")
    assert r["units_leaked"] == 8 and not r["detected"]


def test_only_salted_commitment_with_signatures_over_it_hides_the_decision(tmp_path):
    import json
    from experiments.compromise import log_leakage
    log_leakage.main(["--out", str(tmp_path), "--entries", "4"])
    res = json.loads(next(tmp_path.glob("*/stdout.json")).read_text())["formats"]
    assert res["L_PLAIN"]["recovery_rate"] == 1.0
    assert res["L_HASH"]["recovery_rate"] == 1.0
    assert res["L_COMMIT_SIG"]["recovery_rate"] == 1.0
    assert res["L_COMMIT"]["recovery_rate"] == 0.0


def test_token_arm_detects_like_plain_vlm():
    for s in ("S1_one_host", "S3_both_hosts_collude", "S5_config_tampered"):
        r = run_cell("VSEC_LOG_VLM_TOK", s)
        assert r["units_leaked"] == 0 and r["detected"] and r["evidence"]["third_party_verifiable"], s
    assert not run_cell("VSEC_LOG_VLM_TOK", "S6_legitimate")["detected"]


def test_token_contract_equivalent_and_witness_learns_no_names(tmp_path):
    import json
    from experiments.compromise import tokens
    tokens.main(["--out", str(tmp_path), "--entries", "8"])
    res = json.loads(next(tmp_path.glob("*/stdout.json")).read_text())
    assert res["equivalence"]["mismatches"] == 0 and res["equivalence"]["allowed_by_readable"] > 0
    assert res["witness"]["plain"]["recovered_exact"] == 8
    assert res["witness"]["tokens"]["recovered_exact"] == 0
    assert res["witness"]["tokens"]["pair_patterns"]["same_region_different_unit"]["recognised"] == 0


def _frozen_world(arm, scenario):
    from experiments.compromise.run import World, req
    w = World(arm, scenario)
    attack = [req("R003", 30)] if scenario == "S2_canary" else \
        [] if scenario == "S4_log_rewrite" else [req("R009", u, requester="attacker") for u in range(4, 12)]
    for q in attack + [req("R003", u) for u in range(4, 20)]:
        w.request(q, origin="A" if q in attack else "client")
    assert w.frozen
    return w


def test_the_evidence_is_checked_by_a_verifier_that_holds_only_public_material():
    from experiments.compromise.run import third_party_verify
    for arm in ("VSEC_LOG_VLM", "VSEC_LOG_VLM_TOK"):
        for s in ("S1_one_host", "S2_canary", "S3_both_hosts_collude", "S4_log_rewrite", "S5_config_tampered"):
            r = run_cell(arm, s)
            assert r["evidence"]["third_party_verified"] is True, (arm, s, r["evidence"]["verification"])
    for s in ("S1_one_host", "S2_canary"):                        # nothing pinned: nothing to replay
        r = run_cell("VSEC_LOG", s)
        assert r["detected"] and r["evidence"]["third_party_verified"] is False
    assert run_cell("VSEC_LOG", "S4_log_rewrite")["evidence"]["third_party_verified"] is True
    record = _frozen_world("VSEC_LOG_VLM", "S1_one_host").outsider_record()
    assert set(record) == {"role_pk", "log_pk", "pinned", "pinned_sha256", "pinned_config_sha256", "config_store"}
    assert third_party_verify(record, "request signed by compromised role A outside the contract", None)["verified"] is False


def test_the_verifier_refuses_forged_or_empty_evidence():
    import copy
    from experiments.compromise.run import World, req, third_party_verify

    w = _frozen_world("VSEC_LOG_VLM", "S1_one_host")
    kind, record = w.evidence["kind"], w.outsider_record()
    assert third_party_verify(record, kind, w.proof)["verified"]
    forged = copy.deepcopy(w.proof)
    forged["sig"] = forged["sig"][:-2] + ("00" if forged["sig"][-2:] != "00" else "01")
    assert not third_party_verify(record, kind, forged)["verified"]              # not signed by the accused role
    forged = copy.deepcopy(w.proof)
    forged["entry"]["decision"]["unit"] = 5
    assert not third_party_verify(record, kind, forged)["verified"]              # opening does not match
    other = World("VSEC_LOG_VLM", "S1_one_host").outsider_record()
    assert not third_party_verify(other, kind, w.proof)["verified"]              # other keys

    honest = World("VSEC_LOG_VLM", "S6_legitimate")                              # frame an honest, allowed decision
    assert honest.request(req("R003", 4), origin="client") is not None
    entry = honest.log.entries[0]
    framed = {"entry": entry, "prior": [], "head": honest.log.head(honest.log.entries)}
    res = third_party_verify(honest.outsider_record(), "co-signed decision fails replay of the pinned contract", framed)
    assert not res["verified"] and "allows" in res["statement"]
    framed_role = {"entry": entry, "role": "A", "sig": entry["sigs"]["A"], "prior": [],
                   "head": honest.log.head([])}
    res = third_party_verify(honest.outsider_record(), "request signed by compromised role A outside the contract",
                             framed_role)
    assert not res["verified"] and "allows" in res["statement"]

    w = _frozen_world("VSEC_LOG_VLM", "S4_log_rewrite")
    same = {"seen_head": w.proof["seen_head"], "new_head": w.proof["seen_head"]}
    assert not third_party_verify(w.outsider_record(), w.evidence["kind"], same)["verified"]
    assert not third_party_verify(w.outsider_record(), "configuration store differs from the hash both roles pinned",
                                  None)["verified"]                              # the store is untouched here


def test_a_seed_makes_the_evidence_detail_reproducible():
    for arm, s in (("VSEC_LOG_VLM", "S3_both_hosts_collude"), ("VSEC_LOG_VLM_TOK", "S1_one_host")):
        a, b = run_cell(arm, s, seed=11), run_cell(arm, s, seed=11)
        assert a == b and a["evidence"]["detail"]["nonce"]
        assert run_cell(arm, s, seed=12)["evidence"]["detail"]["nonce"] != a["evidence"]["detail"]["nonce"]
        assert run_cell(arm, s)["evidence"]["detail"]["nonce"] != run_cell(arm, s)["evidence"]["detail"]["nonce"]


def test_region_inference_by_the_token_witness_is_measured_not_assumed(tmp_path):
    import json
    from experiments.compromise import tokens
    tokens.main(["--out", str(tmp_path)])
    res = json.loads(next(tmp_path.glob("*/stdout.json")).read_text())["region_inference"]
    one = res["single_region_scope"]                     # one region in scope: every logged pair shares it
    assert one["witness"]["table_size"]["same_region_recognised"] == one["same_region_pairs"] > 0
    assert one["witness"]["table_size"]["false_same_region"] == 0
    mixed = res["two_region_scope_mixed"]                # two regions, no pattern: nothing beyond the base rate
    assert mixed["witness"]["table_size"]["same_region_recognised"] == 0 and mixed["best_accuracy_minus_baseline"] <= 0.05
    affine = res["two_region_scope_requesters_keep_to_a_region"]   # linkable requester tokens leak the region pattern
    assert affine["best_accuracy_minus_baseline"] > 0.1
    assert affine["witness"]["same_requester"]["accuracy"] > affine["majority_baseline"]
    same = res["two_region_scope_earlier_one_region_table_same_key"]     # a kept table under the same key splits exactly
    assert same["witness"]["earlier_table"]["accuracy"] == 1.0
    assert same["witness"]["earlier_table"]["same_region_recognised"] == same["same_region_pairs"]
    assert same["witness"]["earlier_table"]["false_same_region"] == 0
    other = res["two_region_scope_earlier_one_region_table_other_key"]   # after a key rotation it says nothing
    assert other["witness"]["earlier_table"]["false_same_region"] == \
        other["pairs_with_different_slots"] - other["same_region_pairs"]
    assert other["best_accuracy_minus_baseline"] <= 0.05
