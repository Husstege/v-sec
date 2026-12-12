"""The comparison tools must notice a changed result, and only skip what they name."""

import copy
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import native_parity_check as npc          # noqa: E402
import rerun_check as rc                   # noqa: E402

RUNS = ROOT / "results" / "runs"
E16, E18, E19 = "20261205T112351Z-2f25c1ff", "20261205T115631Z-8ee7253d", "20261205T122555Z-4d1e421d"
E20, E21TOK, E27 = "20261205T123504Z-11507964", "20261205T130945Z-b874fae6", "20261205T154228Z-2eaad9ce"
E28, E32 = "20261205T154237Z-209268a4", "20261206T084909Z-cb29a1db"
NATIVE = RUNS / "20261206T090000Z-native-single-read"
NATIVE_RERUN = RUNS / "20261206T102453Z-windows-e31-e32-daf75f6b"

REGISTERED_PAIRS = [
    (E16, "20261206T092637Z-5a6ca1d8"), ("20261205T113048Z-88a26f6c", "20261206T092640Z-9a86de36"),
    (E18, "20261206T092642Z-5c4caab8"), (E19, "20261206T092643Z-039b4434"), (E21TOK, "20261206T092643Z-039b4434"),
    (E20, "20261206T092646Z-1473434f"), ("20261205T130946Z-087b3ff3", "20261206T092649Z-620e61d1"),
    ("20261205T144546Z-0a6d6028", "20261205T194100Z-88e1e5fc"), ("20261205T144546Z-0a6d6028", "20261205T194120Z-0c5f7c31"),
    ("20261205T145339Z-5fc68ecb", "20261205T194100Z-88e1e5fc"), (E27, "20261205T194105Z-346f9199"),
    (E28, "20261205T194107Z-47c837a4"), ("20261205T170710Z-47815e3d", "20261205T194109Z-3c063626"),
    ("20261205T182918Z-385a3cdb", "20261205T194111Z-1171969d"), ("20261205T182918Z-11f46139", "20261205T194114Z-2c133dd6"),
    ("20261205T172550Z-471720d9", "20261205T194116Z-99b2257f"), ("20261205T172606Z-c27d8a7f", "20261205T194118Z-0d0d98b6"),
    ("20261205T172607Z-2dd1d5a7", "20261205T194120Z-0c5f7c31"), ("20261205T172606Z-c27d8a7f", "20261205T194131Z-de2e4f72"),
    (E32, "20261206T102727Z-a34cdb8f"),
]


def changed(tmp_path, run, mutate):
    data = json.loads((RUNS / run / "stdout.json").read_text(encoding="utf-8"))
    mutate(data)
    path = tmp_path / "changed.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return rc.compare(RUNS / run, path)


def test_k9_log_hashes_and_product_build_are_skipped_but_its_version_is_not(tmp_path):
    run = "20261207T085344Z-4505d1fe"
    def mutate(d, platform=None):
        d["artifacts"] = {k: "00" * 32 for k in d["artifacts"]}
        d["product"]["binary_sha256"] = "11" * 32
        if platform:
            d["environment"]["platform"] = platform
    assert not changed(tmp_path, run, mutate)["equal"]                      # same platform: the build must match
    res = changed(tmp_path, run, lambda d: mutate(d, "Windows-11-10.0.26300-SP0"))
    assert res["equal"] and sum(v["count"] for v in res["ignored"].values()) == 3
    assert not changed(tmp_path, run, lambda d: d["product"].update(version="2.2.3"))["equal"]
    assert not changed(tmp_path, run, lambda d: d["summary"]["VAULT_DIRECT"]["S2"].update({"exact replay": False}))["equal"]


def test_role_decision_nonces_are_skipped_but_their_outcome_is_not(tmp_path):
    run = "20261207T102119Z-97b054c8"
    def nonce(d):
        for r in d["rows"]:
            for x in r.get("role_decisions", []):
                x["nonce"] = "00"
    assert changed(tmp_path, run, nonce)["equal"]
    def outcome(d):
        next(r for r in d["rows"] if r.get("role_decisions"))["role_decisions"][0]["ok"] = True
    assert not changed(tmp_path, run, outcome)["equal"]


@pytest.mark.parametrize("registered,rerun", REGISTERED_PAIRS)
def test_registered_reruns_stay_equal_under_the_full_comparison(registered, rerun):
    res = rc.compare(RUNS / registered, RUNS / rerun)
    assert res["equal"], res["differences"]
    assert res["values_compared"] > 25


def row(data, arm, scenario):
    return next(r for r in data["rows"] if r["arm"] == arm and r["scenario"] == scenario)


MUTATIONS = {
    "row changed while the summary is intact": (E19, lambda d: row(d, "B2", "S1_one_host").update(units_leaked=999)),
    "all rows removed": (E18, lambda d: d.update(rows=[])),
    "one row removed": (E18, lambda d: d["rows"].pop()),
    "witness statements 1 -> 200": (E32, lambda d: d["steady_state_cost"]["WITNESSED"].update(witness_attestations=200)),
    "evidence detail replaced": (E19, lambda d: row(d, "VSEC_LOG", "S1_one_host")["evidence"].update(detail={"x": 1})),
    "evidence kind changed": (E19, lambda d: row(d, "VSEC_LOG", "S1_one_host")["evidence"].update(kind="other")),
    "plain requester in the evidence changed": (
        E21TOK, lambda d: row(d, "VSEC_LOG_VLM", "S2_canary")["evidence"]["detail"].update(requester="someone")),
    "summary cell changed": (E19, lambda d: d["summary"]["B2"]["S1_one_host"].update(leaked=0)),
    "scenario missing from the summary": (E19, lambda d: d["summary"]["B2"].pop("S1_one_host")),
    "dictionary size changed": (E20, lambda d: d.update(dictionary_size=1)),
    "workload changed": (E27, lambda d: d["workload"].update(requests=1)),
    "fixture changed": (E16, lambda d: d["fixture"].update(records=1)),
    "row changed without a summary": (E16, lambda d: d["rows"][0].update(answered=-1)),
    "sites changed": (E28, lambda d: d.update(sites={})),
    "faults that leak changed": (E18, lambda d: d.update(faults_that_leak={})),
    "true became 1": (E19, lambda d: row(d, "VSEC_LOG", "S1_one_host").update(detected=1)),
}


@pytest.mark.parametrize("name", MUTATIONS)
def test_a_changed_result_is_a_difference(tmp_path, name):
    run, mutate = MUTATIONS[name]
    res = changed(tmp_path, run, mutate)
    assert not res["equal"] and res["difference_count"] >= 1, name


def test_only_the_named_volatile_paths_are_skipped_and_they_are_reported(tmp_path):
    def mutate(d):
        row(d, "VSEC_LOG", "S1_one_host")["evidence"]["detail"]["nonce"] = "00"
        row(d, "VSEC_LOG_VLM_TOK", "S1_one_host")["evidence"]["detail"]["slot"] = "00"
    res = changed(tmp_path, E21TOK, mutate)
    assert res["equal"] and sum(v["count"] for v in res["ignored"].values()) == 2
    res = changed(tmp_path, E32, lambda d: d["steady_state_cost"]["IN_MEMORY"].update(ms_per_release=99.0))
    assert res["equal"] and list(res["ignored"]) == ["steady_state_cost/*/ms_per_release (wall-clock timing)"]


def test_additions_in_the_rerun_are_reported_and_fail_only_when_strict(tmp_path):
    def mutate(d):
        d["summary"]["NEW_ARM"] = {"S1_one_host": {"leaked": 0}}
        d["rows"].append(dict(d["rows"][0], arm="NEW_ARM"))
    res = changed(tmp_path, E19, mutate)
    assert res["equal"] and res["only_in_rerun"] == ["rows/NEW_ARM|S1_one_host", "summary/NEW_ARM"]
    data = json.loads((RUNS / E19 / "stdout.json").read_text(encoding="utf-8"))
    mutate(data)
    path = tmp_path / "strict.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    assert not rc.compare(RUNS / E19, path, strict=True)["equal"]


def test_a_run_without_results_is_not_comparable(tmp_path):
    for body in ({"run_id": "x"}, {"run_id": "x", "summary": {}, "rows": []}):
        path = tmp_path / "empty.json"
        path.write_text(json.dumps(body), encoding="utf-8")
        res = rc.compare(path, RUNS / E19)
        assert not res["equal"] and "no comparable value" in res["error"]


def native_changed(tmp_path, mutate, case="E13-single"):
    data = json.loads((NATIVE / f"{case}.json").read_text(encoding="utf-8"))
    mutate(data)
    path = tmp_path / "native.json"
    path.write_text(json.dumps(data), encoding="utf-8")
    return npc.compare(NATIVE / f"{case}.json", path)


@pytest.mark.parametrize("case", ["E12-single", "E12-double", "E13-single", "E13-double"])
def test_registered_native_reruns_stay_equal(case):
    res = npc.compare(NATIVE / f"{case}.json", NATIVE_RERUN / f"{case}.json")
    assert res["equal"] and res["values_compared"] > 500, res
    assert res["scales_measured_only_in_rerun"] == ([131072] if case == "E12-single" else [])


def each_scale(fn):
    def mutate(d):
        for s in d["scales"]:
            if s["status"] == "measured":
                fn(s["arms"])
    return mutate


NATIVE_MUTATIONS = {
    "B2 hit counter": each_scale(lambda a: a["B2Unit"]["hit"].update(peak_plaintext_bytes={"min": 9, "max": 9})),
    "rejected returns bytes": each_scale(lambda a: a["VsecUnit"]["rejected"].update(returned_bytes={"min": 128, "max": 128})),
    "scales missing": lambda d: d.update(scales=d["scales"][:1]),
    "scales rejected": lambda d: [s.update(status="layout_rejected") for s in d["scales"][1:]],
    "peak plaintext 148 -> 149": each_scale(lambda a: a["VsecUnit"]["hit"]["peak_plaintext_bytes"].update(max=149)),
    "manifest read bytes": each_scale(lambda a: a["VsecUnit"]["manifest_workload"].update(manifest_ciphertext_read_bytes=176)),
    "cross-unit rejections 4 -> 0": each_scale(
        lambda a: a["VsecUnit"]["key_audit"].update(representative_cross_unit_rejections=0)),
    "arm missing": each_scale(lambda a: a.pop("B2Region")),
    "other native source": lambda d: d["source_sha256"].update({"jumper_scale/Program.cs": "00"}),
    "other read mode": lambda d: d.update(single_read=False),
}


@pytest.mark.parametrize("name", NATIVE_MUTATIONS)
def test_a_changed_native_report_is_a_difference(tmp_path, name):
    assert not native_changed(tmp_path, NATIVE_MUTATIONS[name])["equal"], name


def test_fixture_dependent_native_values_are_skipped_and_listed(tmp_path):
    res = native_changed(tmp_path, each_scale(lambda a: a["VsecUnit"]["hit"]["routing_identifiers"].update(max=4)))
    assert res["equal"] and "*/routing_identifiers" in res["not_compared"]
