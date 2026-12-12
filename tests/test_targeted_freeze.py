from experiments.compromise.targeted import SCENARIOS, TargetedWorld, run_cell


def test_targeted_freeze_never_leaks_and_keeps_detecting():
    quiet = {"S6_legitimate", "S9_replayed_request"}
    for mode in ("GLOBAL", "TARGETED"):
        for s in SCENARIOS:
            r = run_cell(mode, s)
            assert r["units_leaked"] == 0, (mode, s)
            assert r["second_round_served"] == (4 if s == "S9_replayed_request" else 0), (mode, s)
            assert r["detected"] == (s not in quiet), (mode, s)


def test_targeted_freeze_keeps_service_where_global_stops():
    for s in ("S1_one_host", "S2_canary", "S3_both_hosts_collude", "S5_config_tampered",
              "S7_requester_canary_probe"):
        assert run_cell("GLOBAL", s)["legit_served"] == 0, s
        assert run_cell("TARGETED", s)["legit_served"] == 16, s
    assert run_cell("GLOBAL", "S4_log_rewrite")["legit_served"] == 5
    assert run_cell("TARGETED", "S4_log_rewrite")["legit_served"] == 15


def test_refresh_keeps_unit_keys_and_voids_stolen_shares():
    for s in ("S1_one_host", "S3_both_hosts_collude"):
        r = run_cell("TARGETED", s)
        assert r["share_epoch"] == 1 and r["stale_shares_open_data"] is False, s


def test_framing_blocks_the_victim_without_requester_signatures():
    r = run_cell("TARGETED", "S8_framed_requester")
    assert r["blocked_requesters"] == ["analyst-7"] and r["legit_served"] == 0


def test_requester_signatures_stop_framing_and_replay():
    r = run_cell("TARGETED_SIGNED", "S8_framed_requester")
    assert not r["detected"] and r["blocked_requesters"] == [] and r["legit_served"] == 16
    assert r["rejected_unauthenticated"] == 1
    r = run_cell("TARGETED_SIGNED", "S9_replayed_request")
    assert r["second_round_served"] == 0 and r["rejected_unauthenticated"] == 4 and r["legit_served"] == 16


def test_signed_canary_request_is_verifiable_evidence():
    r = run_cell("TARGETED_SIGNED", "S7_requester_canary_probe")
    assert r["blocked_requesters"] == ["mallory"] and r["evidence"]["third_party_verifiable"]
    assert r["legit_served"] == 16
    assert not run_cell("TARGETED", "S7_requester_canary_probe")["evidence"]["third_party_verifiable"]


def test_stolen_requester_key_blocks_its_owner():
    r = run_cell("TARGETED_SIGNED", "S10_stolen_requester_key")
    assert r["blocked_requesters"] == ["analyst-7"] and r["legit_served"] == 0


def test_signed_arm_keeps_compromise_results():
    for s in SCENARIOS[:7]:
        a, b = run_cell("TARGETED", s), run_cell("TARGETED_SIGNED", s)
        assert (a["units_leaked"], a["legit_served"], a["detected"]) == \
            (b["units_leaked"], b["legit_served"], b["detected"]), s


def test_default_compromise_model_unchanged():
    from experiments.compromise.run import run_cell as e19
    assert e19("VSEC_LOG_VLM", "S1_one_host")["legit_served"] == 0
    w = TargetedWorld("TARGETED", "S6_legitimate")
    assert w.epoch == 0 and not w.blocked
