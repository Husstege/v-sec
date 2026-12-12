from experiments.pq_acceptance.rollback import ARMS, SCENARIOS, run_cell


def test_rollback_after_restart_only_stopped_by_the_witness_in_every_case():
    want = {  # rollback released?
        "IN_MEMORY": {"R1_no_restart": False, "R2_restart": True, "R3_restart_state_restored": True,
                      "R4_restart_clock_back": True},
        "PERSISTENT": {"R1_no_restart": False, "R2_restart": False, "R3_restart_state_restored": True,
                       "R4_restart_clock_back": False},
        "WITNESSED": {"R1_no_restart": False, "R2_restart": False, "R3_restart_state_restored": False,
                      "R4_restart_clock_back": False, "R7_replayed_attestation": False},
    }
    for arm, cells in want.items():
        for scenario, released in cells.items():
            assert run_cell(arm, scenario)["rollback_released"] is released, (arm, scenario)


def test_legitimate_use_after_restart_and_the_price_of_an_unavailable_witness():
    for arm in ARMS:
        r = run_cell(arm, "R5_legitimate_after_restart")
        assert r["legit_released"] == r["legit_requests"] == 3, arm
    assert run_cell("WITNESSED", "R6_witness_unavailable")["legit_released"] == 1        # fails closed
    assert run_cell("IN_MEMORY", "R6_witness_unavailable")["legit_released"] == 2
    assert not run_cell("IN_MEMORY", "R7_replayed_attestation")["applicable"]
    assert set(SCENARIOS) >= {"R1_no_restart", "R7_replayed_attestation"}


def test_timing_is_repeated_and_reported_with_its_spread():
    from experiments.pq_acceptance.rollback import steady_state_cost
    cost = steady_state_cost(n=5, repeats=3)
    for arm in ARMS:
        c = cost[arm]
        assert c["timing_repeats"] == 3 and len(c["ms_per_release_runs"]) == 3 and c["released"] == 5
        assert c["ms_per_release_min"] <= c["ms_per_release"] <= c["ms_per_release_max"]
    assert cost["WITNESSED"]["witness_attestations"] == 1 and cost["IN_MEMORY"]["witness_attestations"] == 0
