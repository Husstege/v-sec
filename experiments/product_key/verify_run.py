"""Offline check of a product-key acceptance run (docs/PRODUCT_KEY_PATCH_PROTOCOL.md), from its own files only.

  python -m experiments.product_key.verify_run <run folder>

Checks: every artifact hash in manifest.json; every source hash against this checkout (as is or with Windows line
endings); every line of the broker's audit log against the broker key it names; the lookups in the audit log against
the T7 rows of stdout.json; the value the agent received against the synthetic truth (operator/cells.json); and that
all expectations are met. Prints the result as JSON.
"""

import hashlib
import json
import sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ROOT = Path(__file__).resolve().parents[2]


def canonical(obj) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def verify(run: Path) -> dict:
    report = json.loads((run / "stdout.json").read_text(encoding="utf-8"))
    manifest = json.loads((run / "manifest.json").read_text())
    out = {"run_id": report["run_id"]}
    out["artifacts_checked"] = len(manifest["artifacts"])
    out["artifacts_differing"] = [p for p, h in manifest["artifacts"].items()
                                  if hashlib.sha256((run / p).read_bytes()).hexdigest() != h]
    differing = []
    for p, h in manifest["sources"].items():
        raw = (ROOT / p).read_bytes()
        crlf = raw.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")
        if h not in (hashlib.sha256(raw).hexdigest(), hashlib.sha256(crlf).hexdigest()):
            differing.append(p)
    out["sources_checked"], out["sources_differing"] = len(manifest["sources"]), differing
    lines = [json.loads(line) for line in (run / "broker" / "broker-audit.jsonl").read_text().splitlines()]
    broker = Ed25519PublicKey.from_public_bytes(bytes.fromhex(lines[0]["event"]["broker"]))
    valid = 0
    for line in lines:
        broker.verify(bytes.fromhex(line["signature"]), canonical(line["event"]))
        valid += 1
    out["audit_lines_signed"] = valid
    audit = [(e["result"], e["shares"], e["ciphertext_bytes"], e["request"]["body"]["invoice"], e["request"]["body"]["field"])
             for e in (l["event"] for l in lines) if e["kind"] == "lookup"]
    t7 = report["tests"]["T7"]
    rows = [(t7[k]["result"], t7[k]["shares"], t7[k]["ciphertext_bytes"], t7[k]["invoice"], t7[k]["field"])
            for k in ("status_427_to_A", "amount_427", "iban_427", "status_428", "status_427_to_B")]
    out["audit_lookups_equal_t7_rows"] = audit == rows
    cells = json.loads((run / "operator" / "cells.json").read_text())
    truth = next(c["value"] for c in cells if c["invoice"] == 427 and c["field"] == "status")
    received = sorted((run / "broker" / "agent-received").glob("value-*.txt"))
    out["values_received"] = len(received)
    out["received_value_equals_truth"] = [p.read_text() == truth for p in received]
    out["expectations_met"] = sum(report["expectations"].values())
    out["expectations_total"] = len(report["expectations"])
    out["ok"] = (not out["artifacts_differing"] and not differing and out["audit_lookups_equal_t7_rows"]
                 and out["received_value_equals_truth"] == [True] and out["expectations_met"] == out["expectations_total"])
    return out


if __name__ == "__main__":
    print(json.dumps(verify(Path(sys.argv[1])), indent=2))
