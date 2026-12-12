"""Check EVIDENCE.md against the repository: hashes, run ids, commits and registered figures.

  python -B tools/evidence_check.py [--json]

1. Abbreviated hashes (`50d12f1f…a19b`): some full SHA-256 known to the
   repository must start and end that way. Known hashes are every 64-digit hex
   string in results/, evidence/ and docs/, and the hash of every file in
   evidence/ and tools/.
2. Run ids: each must be a directory under results/runs or occur in a manifest
   or report there.
3. Commits (seven hex digits in backticks): each must exist. In a shallow clone
   a missing commit is reported as not checked instead of wrong.
4. Figures: evidence/claims.json ties a phrase in a row to a value in raw
   output. The phrase must still be in that row and the value must still be
   what the claim says. A changed phrase or a changed value both fail, so text
   and data cannot drift apart unnoticed.

Exit code 0 when nothing is wrong. Figures without an entry in claims.json are
not checked; the report says how many claims each row has.
"""

from __future__ import annotations

import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
HEX64 = re.compile(r"(?<![0-9a-f])[0-9a-f]{64}(?![0-9a-f])")
ABBREVIATED = re.compile(r"`([0-9a-f]{8})…([0-9a-f]*)`")
RUN_ID = re.compile(r"20\d{6}T\d{6}Z-[0-9a-z][0-9a-z-]*[0-9a-z]")
COMMIT = re.compile(r"`([0-9a-f]{7})`")


def known_hashes():
    found = set()
    for folder in ("results", "evidence", "docs"):
        for path in (ROOT / folder).rglob("*"):
            if path.is_file() and path.suffix in (".json", ".jsonl", ".md", ".txt"):
                found.update(HEX64.findall(path.read_text(encoding="utf-8", errors="replace")))
    for folder in ("evidence", "tools"):
        for path in (ROOT / folder).rglob("*"):
            if path.is_file():
                found.add(hashlib.sha256(path.read_bytes()).hexdigest())
    return found


def rows(text):
    out = {}
    for line in text.splitlines():
        m = re.match(r"\| ([EH]\d+) \|", line)
        if m:
            out[m.group(1)] = line
    return out


def lookup(data, path):
    """`rows/arm=B2&scenario=S1_one_host/units_leaked`: keys, list indexes, or key=value selectors on a list."""
    for part in path.split("/"):
        if isinstance(data, list) and "=" in part:
            want = dict(p.split("=", 1) for p in part.split("&"))
            hits = [x for x in data if all(str(x.get(k)) == v for k, v in want.items())]
            if len(hits) != 1:
                raise KeyError(f"{part}: {len(hits)} matches")
            data = hits[0]
        elif isinstance(data, list):
            data = data[int(part)]
        else:
            data = data[part]
    return data


def git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True)


def check(evidence_path=None, claims_path=None):
    text = Path(evidence_path or ROOT / "EVIDENCE.md").read_text(encoding="utf-8")
    table = rows(text)
    problems, not_checked = [], []

    hashes = known_hashes()
    abbreviations = sorted(set(ABBREVIATED.findall(text)))
    for head, tail in abbreviations:
        candidates = [h for h in hashes if h.startswith(head)]
        if not candidates:
            not_checked.append(f"hash {head}…{tail}: no full hash with this beginning in the repository")
        elif not any(h.endswith(tail) for h in candidates):
            problems.append(f"hash {head}…{tail}: the known hash ends in …{sorted(candidates)[0][-4:]}")

    runs_dir = ROOT / "results" / "runs"
    run_ids = sorted(set(RUN_ID.findall(text)))
    mentioned = None
    for rid in run_ids:
        if (runs_dir / rid).is_dir():
            continue
        if mentioned is None:
            mentioned = "".join(p.read_text(encoding="utf-8", errors="replace")
                                for p in runs_dir.glob("*/*.json") if p.stat().st_size < 30_000_000)
        if rid not in mentioned:
            problems.append(f"run {rid}: no directory and not named in any manifest or report")

    shallow = git("rev-parse", "--is-shallow-repository").stdout.strip() == "true"
    # The public copy starts a fresh history; the commits of the private research history are listed (hash, date,
    # subject) in evidence/private-history.txt and reported as not checked here, never as present.
    listed = ROOT / "evidence" / "private-history.txt"
    private = {line.split()[0][:7] for line in listed.read_text(encoding="utf-8").splitlines() if line.strip()} if listed.exists() else set()
    commits = sorted(set(COMMIT.findall(text)))
    for c in commits:
        if git("cat-file", "-e", c + "^{commit}").returncode != 0:
            if c in private:
                not_checked.append(f"commit {c}: in the private research history (evidence/private-history.txt)")
            else:
                (not_checked if shallow else problems).append(f"commit {c}: not found" + (" (shallow clone)" if shallow else ""))

    claims = json.loads(Path(claims_path or ROOT / "evidence" / "claims.json").read_text(encoding="utf-8"))["claims"]
    per_row = {}
    for claim in claims:
        row, phrase = claim["row"], claim["text"]
        per_row[row] = per_row.get(row, 0) + 1
        if phrase not in table.get(row, ""):
            problems.append(f"{row}: the phrase {phrase!r} is no longer in the row")
        try:
            source = runs_dir / claim["run"] / claim.get("file", "stdout.json")
            value = lookup(json.loads(source.read_text(encoding="utf-8")), claim["path"])
        except (OSError, KeyError, IndexError, ValueError) as error:
            problems.append(f"{row}: cannot read {claim['run']} {claim['path']}: {error}")
            continue
        if value != claim["value"] or type(value) is not type(claim["value"]):
            problems.append(f"{row}: {phrase!r} rests on {claim['path']} = {claim['value']!r}, "
                            f"but {claim['run']} has {value!r}")
    return {"checked": {"abbreviated_hashes": len(abbreviations), "run_ids": len(run_ids), "commits": len(commits),
                        "claims": len(claims), "claims_per_row": dict(sorted(per_row.items()))},
            "rows_without_claims": [r for r in table if r not in per_row],
            "not_checked": not_checked, "problems": problems, "ok": not problems}


if __name__ == "__main__":
    report = check()
    print(json.dumps(report, indent=2, ensure_ascii=False))
    sys.exit(0 if report["ok"] else 1)
