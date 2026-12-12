from experiments.compromise.log_batching import run


def rows():
    _, r = run(hours=6)
    return {x["policy"]: x for x in r}


def test_immediate_log_reveals_grants_and_padding_hides_them():
    r = rows()
    assert r["IMMEDIATE"]["grant_inference_accuracy"] == 1.0 and r["IMMEDIATE"]["linking_success"] == 1.0
    for name, x in r.items():
        if name.startswith("PADDED"):
            assert x["grant_inference_advantage"] == 0.0 and x["hourly_volume_correlation"] is None, name
            assert x["linking_success"] <= 1 / x["batch_size"] + 1e-3, name
        if name.startswith("BATCH"):
            assert x["hourly_volume_correlation"] > 0.9 and x["dummy_entries"] == 0, name


def test_delay_is_bounded_by_the_period_without_overflow():
    r = rows()
    for T in (10, 60, 300):
        assert r[f"BATCH_{T}"]["delay_max_s"] <= T and r[f"PADDED_{T}_max"]["delay_max_s"] <= T
        assert r[f"PADDED_{T}_max"]["unpublished_at_end"] == 0


def test_padded_logs_do_not_depend_on_the_grants_and_the_raw_accuracy_is_reported():
    r = rows()
    for name, x in r.items():
        assert x["log_independent_of_grants"] is name.startswith("PADDED"), name
        assert x["grant_inference_accuracy_raw"] <= x["grant_inference_accuracy"], name      # the floor only lifts
        if name.startswith("BATCH") or name == "IMMEDIATE":
            assert x["grant_inference_accuracy_raw"] == x["grant_inference_accuracy"], name
