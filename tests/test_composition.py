from experiments.composition.run import ARMS, FAULTS, run_cell


def test_no_fault_no_leak_full_service():
    for arm in ARMS:
        r = run_cell(arm, "C0_none")
        assert r["records_leaked"] == 0 and r["legit_correct"] == r["legit_queries"]


def test_seam_faults_leak_only_in_plain_b2():
    for f in ("C1_target_from_request", "C2_gate_error_as_allow", "C3_stale_reader_manifest",
              "C4_ungated_export", "C5_ad_omitted_blob_swap"):
        assert run_cell("B2", f)["records_leaked"] > 0, f
        assert run_cell("B2_CAP", f)["records_leaked"] == 0, f
        assert run_cell("VSEC", f)["records_leaked"] == 0, f


def test_policy_input_and_missing_binding_leak_everywhere():
    for f in ("C6_scope_misconfigured", "C7_version_binding_omitted"):
        for arm in ARMS:
            assert run_cell(arm, f)["records_leaked"] > 0, (arm, f)


def test_all_faults_listed():
    assert len(FAULTS) == 8
