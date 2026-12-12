import json

from experiments.vlm_gate.native_json import equivalence, json_decision, release_contract, verify
from experiments.vlm_gate.vlm_json import decide_text, load


def test_repository_evaluator_matches_the_14_native_checks():
    r = verify()
    assert r["checks"] == 14 and r["agree"] == 14 and r["contract_hash_equal"]


def test_release_contract_is_valid_json_v1_and_matches_flow_except_impossible_used():
    load(json.dumps(release_contract()))
    r = equivalence()
    assert r["mismatches"] == 1 and r["examples"][0]["case_id"] == "edge:used_negative"
    assert r["examples"][0]["json"] == {"error": "DEFAULT_DENY"}          # the JSON form is the stricter side


def test_caller_refuses_extra_and_shadowing_fields():
    good = {"requester": "analyst-7", "region": "R003", "unit": 7, "version": 4}
    assert "error" not in json_decision(good, 0)
    for extra in ({"purpose": "audit"}, {"used": 0}, {"scope": ["R009"]}):
        assert json_decision(dict(good, **extra), 0) == {"error": "CALLER_REFUSED"}


def test_json_evaluator_never_allows_wrong_types():
    text = json.dumps(release_contract())
    ctx = {"requester": "analyst-7", "region": "R003", "unit": 7, "version": 4, "used": 0}
    for k, v in (("unit", 7.0), ("unit", True), ("version", 4.0), ("used", False), ("region", ["R003"])):
        assert decide_text(text, dict(ctx, **{k: v})) == {"error": "CONTEXT_TYPE_ERROR"}


def test_token_contract_in_json_decides_as_flow():
    import itertools
    import os

    from experiments.compromise.run import CONFIG, TOKEN_CONTRACT, token_tables, tokenize_request
    from experiments.vlm_gate.release_json import decide_json, token_release_contract
    from experiments.vlm_gate.vlm_subset import decide
    k = os.urandom(32)
    tables = token_tables(k, CONFIG)
    contract = token_release_contract(tables)
    for r, g, u, v, used in itertools.product(("a", "b"), ("R003", "R009"), range(-1, 34), (3, 4), (0, 63, 64)):
        t = tokenize_request(k, {"requester": r, "region": g, "unit": u, "version": v})
        flow = decide(TOKEN_CONTRACT, t, dict(tables, used=used)).allowed
        js = decide_json(contract, ("requester", "slot", "version", "used"), dict(t, used=used)) is not None
        assert flow == js, (r, g, u, v, used)


def test_experiments_give_the_same_rows_with_json_and_flow_steering():
    from experiments.composition import run as comp
    from experiments.compromise import run as cr
    from experiments.compromise import targeted as tg
    from experiments.vlm_gate import release_json as rj

    def strip(row):
        ev = row.get("evidence")
        return dict(row, evidence={k: v for k, v in ev.items() if k != "detail"} if ev else ev)
    try:
        out = {}
        for e in ("flow", "json"):
            rj.EVALUATOR = e
            out[e] = ([strip(cr.run_cell(a, s)) for a in ("VSEC_LOG_VLM", "VSEC_LOG_VLM_TOK") for s in cr.SCENARIOS],
                      [strip(tg.run_cell("TARGETED_SIGNED", s)) for s in tg.SCENARIOS],
                      [comp.run_cell("VSEC", f) for f in comp.FAULTS])
        assert out["flow"] == out["json"]
    finally:
        rj.EVALUATOR = "json"


def test_aggregate_and_fault_injection_same_with_json_and_flow():
    import hashlib

    from experiments.aggregate.run import Sealed, build_fixture, workloads
    from experiments.fault_injection import run as fi
    from experiments.vlm_gate import release_json as rj
    records = build_fixture(20261205)
    sealed = Sealed(records, hashlib.sha256(b"aggregate-secret").digest())
    wl = workloads(sealed, records)
    try:
        out = {}
        for e in ("flow", "json"):
            rj.EVALUATOR = e
            fi._COMPILED.clear()
            out[e] = [fi.run_workload("VSEC_VLM", f, wl[w], sealed) for f in fi.FAULTS
                      for w in ("W1_dashboard", "W2_differencing")]
        assert out["flow"] == out["json"]
        assert fi._COMPILED["F4_flag_misspelled"] == "FIELD_UNKNOWN"
        assert fi._COMPILED["F5_budget_not_supplied"] == fi._COMPILED["F6_scope_not_configured"] == "NO_CONTRACT"
    finally:
        rj.EVALUATOR = "json"
        fi._COMPILED.clear()
