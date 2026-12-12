"""EVIDENCE.md is checked against the repository: hashes, run ids and the figures tied to raw output."""

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import evidence_check as ec                # noqa: E402

TEXT = (ROOT / "EVIDENCE.md").read_text(encoding="utf-8")
CLAIMS = json.loads((ROOT / "evidence" / "claims.json").read_text(encoding="utf-8"))


def run(tmp_path, text=TEXT, claims=CLAIMS):
    (tmp_path / "EVIDENCE.md").write_text(text, encoding="utf-8")
    (tmp_path / "claims.json").write_text(json.dumps(claims), encoding="utf-8")
    return ec.check(tmp_path / "EVIDENCE.md", tmp_path / "claims.json")


def test_the_register_passes_and_every_row_from_e16_has_checked_figures():
    report = ec.check()
    assert report["ok"], report["problems"]
    assert report["checked"]["claims"] >= 90 and report["checked"]["abbreviated_hashes"] >= 25
    for row in ("E16", "E17", "E18", "E19", "E20", "E21", "E25", "E26", "E27", "E28", "E29", "E30", "E31", "E32"):
        assert report["checked"]["claims_per_row"].get(row, 0) >= 2, row


def test_a_wrongly_abbreviated_hash_is_found(tmp_path):
    for good, bad in (("`50d12f1f…a19b`", "`50d12f1f…a6550`"), ("`d98cdcbd…5785`", "`d98cdcbd…5745`")):
        assert good in TEXT
        report = run(tmp_path, TEXT.replace(good, bad))
        assert not report["ok"] and any(bad.strip("`") in p for p in report["problems"]), bad


def test_an_unknown_run_id_is_found(tmp_path):
    report = run(tmp_path, TEXT.replace("20261205T154228Z-2eaad9ce", "20261205T154228Z-2eaad9cf"))
    assert any("20261205T154228Z-2eaad9cf" in p for p in report["problems"])


def test_a_changed_figure_in_the_text_or_in_the_claim_is_found(tmp_path):
    assert "5,902 requests" in TEXT
    report = run(tmp_path, TEXT.replace("5,902 requests", "5,920 requests"))            # text drifted
    assert any("E27" in p and "5,902 requests" in p for p in report["problems"])
    claims = json.loads(json.dumps(CLAIMS))
    target = next(c for c in claims["claims"] if c["text"] == "5,902 requests")
    target["value"] = 5920                                                             # data would have changed
    report = run(tmp_path, claims=claims)
    assert any("E27" in p and "5902" in p for p in report["problems"])
    target["value"], target["path"] = 5902, "workload/no_such_field"
    assert any("cannot read" in p for p in run(tmp_path, claims=claims)["problems"])


def test_selectors_pick_exactly_one_row():
    data = {"rows": [{"arm": "A", "n": 1}, {"arm": "B", "n": 2}]}
    assert ec.lookup(data, "rows/arm=B/n") == 2
    for bad in ("rows/arm=C/n", "rows/n=1&arm=B/n"):
        try:
            ec.lookup(data, bad)
        except KeyError:
            continue
        raise AssertionError(bad)
