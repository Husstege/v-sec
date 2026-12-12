"""What a stolen copy of a DataLense v0.1 field-projection store gives away through its clear manifests.

  python -B -m experiments.datalense_copy.digest_recovery results/runs/external-atf2-2-dbcopy

An analysis after the fact of the external run on ATF2-2 (EVIDENCE.md E38); it was not fixed beforehand.
The attacker side reads only the archived manifests of the copy: the source file name (which names the field),
`original_sha256` (SHA-256 of the clear CSV) and nothing else. It assumes the CSV layout `field,value\\n<field>,<value>\\n`
of the field projections, which `original_bytes` is consistent with, and tries a short list of common invoice statuses
and every amount from EUR 0.00 to EUR 9,999.99. The synthetic truth is read only afterwards, to score.
"""

import hashlib
import json
import sys
import time
from pathlib import Path

STATUSES = ["SETTLED", "PENDING", "ON_HOLD", "OVERDUE", "PAID", "OPEN", "CLOSED", "UNPAID", "DRAFT", "CANCELLED",
            "PARTIAL", "DISPUTED", "REFUNDED", "VOID", "SENT", "DUE", "LATE", "APPROVED", "REJECTED", "ON HOLD"]
AMOUNTS = [f"EUR {e}.{c:02d}" for e in range(10000) for c in range(100)]


def attack(manifests: Path):
    want = {}
    for m in sorted(manifests.glob("*.json")):
        j = json.loads(m.read_bytes().decode("utf-8-sig"))
        want.setdefault(j["original_sha256"], []).append(j["source_file_name"])
    found = {}
    for field, candidates in (("status", STATUSES), ("amount", AMOUNTS)):
        for value in candidates:
            digest = hashlib.sha256(f"field,value\n{field},{value}\n".encode()).hexdigest()
            if digest in want:
                found.setdefault(digest, value)
    return want, {name: value for digest, value in found.items() for name in want[digest]}


def main(run_dir):
    run = Path(run_dir)
    t0 = time.time()
    want, recovered = attack(run / "copy-manifests" / "clear")
    seconds = round(time.time() - t0, 2)
    sealed_json = len(list((run / "copy-manifests" / "sealed").glob("*.json")))
    truth = {f"invoice_{t['invoice']}_{t['field']}.csv": t["value"]
             for t in json.loads((run / "evidence" / "scoring-only" / "truth.json").read_text())}
    per_field = {}
    for name in truth:
        field = name.split("_")[2].removesuffix(".csv")
        row = per_field.setdefault(field, {"objects": 0, "recovered": 0, "correct": 0})
        row["objects"] += 1
        if name in recovered:
            row["recovered"] += 1
            row["correct"] += recovered[name] == truth[name]
    result = {"analysis": "digest recovery from the clear copy, after the fact", "clear_manifests": sum(map(len, want.values())),
              "distinct_plaintext_digests": len(want), "sealed_manifests_readable": sealed_json,
              "candidates": {"status": len(STATUSES), "amount": len(AMOUNTS)}, "seconds": seconds,
              "by_field": per_field,
              "recovered_total": sum(r["correct"] for r in per_field.values())}
    print(json.dumps(result, indent=2))
    return result


if __name__ == "__main__":
    main(sys.argv[1])
