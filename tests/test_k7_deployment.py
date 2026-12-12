from experiments.deployment.k7 import CHANGES, SITES, apply, evaluate, probes, run_arm


def test_complete_changes_are_correct_in_every_arm():
    ps = probes()
    for arm in SITES:
        for change in CHANGES:
            assert evaluate(arm, *apply(arm, change, set()), ps) == (0, 0), (arm, change)


def test_vsec_omissions_fail_closed():
    rows = run_arm("VSEC", probes())
    assert all(r["single_omissions_that_open"] == 0 and r["pair_omissions_that_open"] == 0 for r in rows)
    assert all(r["single_omissions_that_break"] == r["sites_to_edit"] for r in rows)


def test_b2_opens_where_a_fact_has_one_enforcing_site():
    rows = {r["change"]: r for r in run_arm("B2", probes())}
    assert rows["lower_budget_to_3"]["single_omissions_that_open"] == 1
    assert rows["add_canary_unit_6"]["single_omissions_that_open"] == 2
    assert rows["revoke_requester_mallory"]["single_omissions_that_open"] == 0
    assert rows["revoke_requester_mallory"]["pair_omissions_that_open"] == 2
