"""One manifest per run: what was run, at which commit, and the hash of the raw output.

  python -B tools/run_manifest.py write results/runs/<run_id> --evidence E27 --command "python -B -m ..."
  python -B tools/run_manifest.py check [results/runs]

`write` derives the manifest from the run's own stdout.json (run id, commit,
dirty flag, environment) and adds the SHA-256 of that file. It refuses to
replace an existing manifest. A manifest written after the run says so in
`manifest_provenance`; the command is then the documented one, not a capture.

`check` goes through every run directory that has a stdout.json: the manifest
must exist, name the run, carry the hash of the raw output and agree with it on
commit and dirty flag. Suite and archive directories without a stdout.json are
checked through their own manifests elsewhere. Exit code 0 when all pass.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import sys
from pathlib import Path

SCHEMA = "vsec-run-manifest/v1"


def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def build(run_dir, evidence, command, provenance=None, note=None):
    run_dir = Path(run_dir)
    raw = json.loads((run_dir / "stdout.json").read_text(encoding="utf-8"))
    manifest = {"schema": SCHEMA, "run_id": raw.get("run_id", run_dir.name), "registered": evidence,
                "command": command, "raw_file": "stdout.json", "raw_sha256": digest(run_dir / "stdout.json"),
                "git_commit": raw.get("git_commit"), "git_dirty": raw.get("git_dirty"),
                "environment": raw.get("environment"), "started_utc": raw.get("started_utc")}
    if provenance:
        manifest["manifest_provenance"] = provenance
    if note:
        manifest["note"] = note
    return manifest


def write(run_dir, evidence, command, provenance=None, note=None):
    target = Path(run_dir) / "manifest.json"
    if target.exists():
        raise FileExistsError(f"{target} exists; a registered manifest is not replaced")
    target.write_text(json.dumps(build(run_dir, evidence, command, provenance, note), indent=2) + "\n",
                      encoding="utf-8")
    return target


def check_run(run_dir):
    """Problems with one run directory, as a list of strings (empty when in order)."""
    run_dir = Path(run_dir)
    path = run_dir / "manifest.json"
    if not path.exists():
        return ["no manifest.json"]
    manifest = json.loads(path.read_text(encoding="utf-8"))
    raw = json.loads((run_dir / "stdout.json").read_text(encoding="utf-8"))
    problems = []
    if manifest.get("run_id") != run_dir.name:
        problems.append(f"run_id {manifest.get('run_id')!r} is not the directory name")
    digests = [value for value in (manifest.get("raw_sha256"), manifest.get("stdout_sha256"),
              (manifest.get("artifacts", {}).get("stdout.json") or {}).get("sha256")) if value is not None]
    if not digests:
        problems.append("no hash of stdout.json")
    else:
        actual = digest(run_dir / "stdout.json")
        if any(value != actual for value in digests):
            problems.append("hash of stdout.json does not match")
    commit = manifest.get("git_commit") or manifest.get("commit")
    if commit and raw.get("git_commit") and not raw["git_commit"].startswith(commit) and raw["git_commit"] != "unknown":
        problems.append(f"commit {commit} differs from the run's {raw['git_commit']}")
    dirty = manifest.get("git_dirty", manifest.get("git_dirty_reported_by_run"))
    if dirty is not None and raw.get("git_dirty") is not None and dirty != raw["git_dirty"]:
        problems.append("git_dirty differs from the run's")
    return problems


def check(root):
    report = {}
    for raw in sorted(Path(root).glob("*/stdout.json")):
        problems = check_run(raw.parent)
        if problems:
            report[raw.parent.name] = problems
    return report


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="action", required=True)
    w = sub.add_parser("write")
    w.add_argument("run_dir")
    w.add_argument("--evidence", required=True)
    w.add_argument("--command", required=True)
    w.add_argument("--provenance")
    w.add_argument("--note")
    c = sub.add_parser("check")
    c.add_argument("root", nargs="?", default="results/runs")
    a = ap.parse_args()
    if a.action == "write":
        print(write(a.run_dir, a.evidence, a.command, a.provenance, a.note))
        sys.exit(0)
    problems = check(a.root)
    print(json.dumps({"runs_with_problems": problems, "ok": not problems}, indent=2))
    sys.exit(0 if not problems else 1)
