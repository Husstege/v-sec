"""Every run directory carries a manifest that agrees with its raw output."""

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import run_manifest as rm                  # noqa: E402

KNOWN = {}        # E6 records its hash under the older name stdout_sha256, which the check accepts


def test_all_registered_runs_have_a_manifest_that_matches_their_raw_output():
    assert rm.check(ROOT / "results" / "runs") == KNOWN


def test_a_manifest_is_derived_from_the_run_and_never_replaced(tmp_path):
    run = tmp_path / "20260101T000000Z-aaaaaaaa"
    run.mkdir()
    raw = {"run_id": run.name, "git_commit": "abc123", "git_dirty": False, "environment": {"python": "3.13"}}
    (run / "stdout.json").write_text(json.dumps(raw), encoding="utf-8")
    assert rm.check(tmp_path) == {run.name: ["no manifest.json"]}
    rm.write(run, "EVIDENCE.md E99", "python -B -m x")
    assert rm.check(tmp_path) == {}
    with pytest.raises(FileExistsError):
        rm.write(run, "EVIDENCE.md E99", "python -B -m x")
    (run / "stdout.json").write_text(json.dumps(dict(raw, rows=[1])), encoding="utf-8")
    assert rm.check(tmp_path) == {run.name: ["hash of stdout.json does not match"]}
    (run / "stdout.json").write_text(json.dumps(dict(raw, git_dirty=True)), encoding="utf-8")
    assert "git_dirty differs from the run's" in rm.check(tmp_path)[run.name]


def test_an_older_hash_field_is_accepted_and_a_conflicting_one_is_not(tmp_path):
    import hashlib
    run = tmp_path / "20260101T000000Z-bbbbbbbb"
    run.mkdir()
    (run / "stdout.json").write_text("{}", encoding="utf-8")
    actual = hashlib.sha256(b"{}").hexdigest()
    (run / "manifest.json").write_text(json.dumps({"run_id": run.name, "stdout_sha256": actual}), encoding="utf-8")
    assert rm.check(tmp_path) == {}
    (run / "manifest.json").write_text(json.dumps({"run_id": run.name, "stdout_sha256": actual,
                                                   "raw_sha256": "00" * 32}), encoding="utf-8")
    assert rm.check(tmp_path) == {run.name: ["hash of stdout.json does not match"]}


def test_native_reports_record_where_they_came_from():
    from experiments.pq_acceptance.native_scale import run_state
    state = run_state()
    assert set(state) == {"git_commit", "git_dirty", "script_sha256", "dotnet_sdk", "python"}
    assert set(state["script_sha256"]) == {"native_scale.py", "native_relay.py", "NativeManifestRelay.cs"}
    assert len(state["git_commit"]) == 40 or state["git_commit"] == "unknown"
