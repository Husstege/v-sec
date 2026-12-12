"""The standalone evidence verifier (second implementation, no VSEC imports) against archived and fresh evidence.

Version 2 reports three things separately: cosigned_log_entry, policy_compliance (never evaluated here) and
delivery. Version 1 called the first one "authorization", which read as more than it checks."""

import hashlib
import json
import subprocess
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VERIFY = ROOT / "tools" / "evidence_verify.py"
ARCHIVE = ROOT / "results" / "runs" / "20261206T181201Z-windows-evidence-check"
FOLLOWUP = ROOT / "results" / "runs" / "20261206T183328Z-windows-audit-followup"


def verify(proof, trust, payload=None, cwd=None):
    args = [sys.executable, "-I", "-B", str(VERIFY), str(proof), "--trust", str(trust)]
    if payload:
        args += ["--payload", str(payload)]
    p = subprocess.run(args, capture_output=True, cwd=cwd, timeout=120)
    return json.loads(p.stdout), p.returncode


def test_the_archived_package_and_verifier_match_the_manifest():
    manifest = json.loads((ARCHIVE / "manifest.json").read_text(encoding="utf-8"))
    assert hashlib.sha256((ARCHIVE / "package.zip").read_bytes()).hexdigest() == manifest["package"]["sha256"]
    with zipfile.ZipFile(ARCHIVE / "package.zip") as z:
        assert hashlib.sha256(z.read("verify.py")).hexdigest() == manifest["verifier"]["sha256"]       # version 1
        listed = json.loads(z.read("manifest.json"))["sha256"]
        for name, digest in listed.items():
            assert hashlib.sha256(z.read(name.replace("\\", "/"))).hexdigest() == digest, name
    source = VERIFY.read_text(encoding="utf-8")
    assert "experiments" not in source and "harness" not in source          # imports no VSEC code
    assert VERIFY.read_bytes() == (FOLLOWUP / "verification" / "evidence_verify_v2.py").read_bytes()   # version 2
    listed = json.loads((FOLLOWUP / "manifest.json").read_text(encoding="utf-8"))["sha256"]
    assert len(listed) == 56
    for name, digest in listed.items():
        assert hashlib.sha256((FOLLOWUP / name.replace("\\", "/")).read_bytes()).hexdigest() == digest, name


def test_the_windows_evidence_gives_the_same_verdicts_here(tmp_path):
    with zipfile.ZipFile(ARCHIVE / "package.zip") as z:
        z.extractall(tmp_path, [n for n in z.namelist() if n.startswith("proof-run/")])
    run = tmp_path / "proof-run"
    cases = [c for c in json.loads((FOLLOWUP / "verification" / "checks.json").read_text(encoding="utf-8"))["cases"]
             if (run / f"{c['case']}.json").exists()]
    assert len(cases) == 10
    payloads = {"signed_receipt": "received.bin", "wrong_payload": "altered.bin"}
    for case in cases:
        name = case["case"]
        trust = run / f"{name}.trust.json"
        out, code = verify(run / f"{name}.json", trust if trust.exists() else run / "trust.json",
                           run / payloads[name] if name in payloads else None)
        assert (out, code) == (case["result"], case["exit"]) and case["passed"], name
        assert [out["cosigned_log_entry"], out["delivery"], code] == case["expected"], name
        assert out["policy_compliance"] == "not_evaluated" and out["schema_version"] == 2, name


def test_cosigning_is_established_but_not_that_the_decision_was_allowed(tmp_path):
    """Two colluding role hosts co-sign a request outside the contract. The standalone verifier confirms the
    signatures and the log entry; only a replay of the pinned contract shows the decision was not allowed."""
    from experiments.compromise.run import World, public, req, third_party_verify
    from experiments.vlm_gate import release_json as rj

    w = World("VSEC_LOG_VLM", "S3_both_hosts_collude")
    assert w.request(req("R009", 4, requester="attacker"), origin="A") is None and w.frozen
    entry = w.proof["entry"]
    bundle = {"approval": {"entry": public(entry), "head": w.proof["head"],
                           "opening": {"decision": entry["decision"], "salt": entry["salt"]}}}
    trust = {role: key.public_bytes_raw().hex() for role, key in w.pk.items()}
    trust.update(log=w.log.pk.public_bytes_raw().hex(), config_sha256=w.pinned_config_sha,
                 contract_sha256=rj.canon_hash(w.json_contract), recipients={})
    (tmp_path / "p.json").write_text(json.dumps(bundle), encoding="utf-8")
    (tmp_path / "t.json").write_text(json.dumps(trust), encoding="utf-8")
    out, code = verify(tmp_path / "p.json", tmp_path / "t.json")
    expected = {"schema_version": 2, "cosigned_log_entry": "verified", "policy_compliance": "not_evaluated",
                "delivery": "unproven"}
    assert (out, code) == (expected, 0)
    archived = verify(FOLLOWUP / "verification" / "S3-proof.json", FOLLOWUP / "verification" / "S3-trust.json")
    assert archived == (expected, 0)                           # the same case as produced on Windows
    check = third_party_verify(w.outsider_record(), w.evidence["kind"], w.proof)
    assert check["verified"] and "refuses" in check["statement"]
