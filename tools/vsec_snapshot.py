#!/usr/bin/env python3
"""Read-only inventory and snapshot of the original VSEC Core.

Author: Emil Husstege. Status [G]. Standard library only; runs on Windows,
macOS and Linux with Python 3.10 or later.

Two steps:

1. inventory  Walk one or more roots READ-ONLY and write a manifest with, per
              file: relative path, size, modification time, SHA-256 and a
              category (source, canon, test, measurement, index, projection,
              bloom, other). For every Git repository found it records HEAD,
              branch and whether the working tree is dirty. Nothing in the
              roots is opened for writing.

2. snapshot   Copy exactly the files in a manifest into a NEW directory,
              verify every SHA-256 after copying, write SHA256SUMS and
              SNAPSHOT.json, and mark all files read-only. The destination
              must not exist yet. The originals are not touched.

Excluded paths (--exclude) are never read, not even listed. Use this for any
directory that must stay out of scope.

Examples:
  python tools/vsec_snapshot.py inventory --root D:/vsec --exclude D:/vsec/private --out inventory.json
  python tools/vsec_snapshot.py snapshot --manifest inventory.json --dest E:/vsec-core-snapshot-2026-12-05
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

CATEGORIES = [  # first match wins; lowercase substring of the relative path
    ("canon", ("canon",)),
    ("projection", ("datalens", "data_lens", "projection")),
    ("index", ("dead_index", "deadindex", "dead-index", "semantic_index")),
    ("bloom", ("bloom",)),
    ("test", ("test", "spec_", "benchmark", "bench")),
    ("measurement", ("result", "evidence", "report", "metrics", "verifier", "output", ".csv", ".log")),
    ("source", (".py", ".rs", ".go", ".c", ".h", ".cpp", ".js", ".ts", ".java", ".cs", ".ps1", ".sh",
                ".toml", ".cfg", ".ini", ".yaml", ".yml", ".json")),
]
SKIP_DIRS = {".git", "__pycache__", ".venv", "venv", "node_modules", "target", ".mypy_cache"}


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def categorize(rel: str) -> str:
    low = rel.lower().replace("\\", "/")
    for name, needles in CATEGORIES:
        if any(n in low for n in needles):
            return name
    return "other"


def git_info(repo: Path) -> dict:
    def g(*a):
        try:
            return subprocess.run(["git", "-C", str(repo), *a], capture_output=True, text=True,
                                  check=True).stdout.strip()
        except Exception as exc:
            return f"unavailable: {type(exc).__name__}"
    return {"path": str(repo), "head": g("rev-parse", "HEAD"), "branch": g("rev-parse", "--abbrev-ref", "HEAD"),
            "dirty": g("status", "--porcelain") not in ("",), "last_commit": g("log", "-1", "--format=%H %cI %s")}


def _excluded(path: Path, excludes: list[Path]) -> bool:
    rp = path.resolve()
    return any(rp == e or e in rp.parents for e in excludes)


def inventory(roots: list[str], excludes: list[str], out: str) -> dict:
    ex = [Path(e).resolve() for e in excludes]
    files, repos, skipped = [], [], []
    for root in roots:
        root_p = Path(root).resolve()
        if _excluded(root_p, ex):
            continue
        for dirpath, dirnames, filenames in os.walk(root_p, followlinks=False):
            d = Path(dirpath)
            if (d / ".git").exists():
                repos.append(git_info(d))
            dirnames[:] = [n for n in dirnames if n not in SKIP_DIRS and not _excluded(d / n, ex)]
            for name in filenames:
                p = d / name
                if _excluded(p, ex):
                    continue
                if p.is_symlink():
                    skipped.append({"path": str(p), "reason": "symlink not followed"})
                    continue
                try:
                    st = p.stat()
                    files.append({
                        "root": str(root_p),
                        "rel": p.relative_to(root_p).as_posix(),
                        "size": st.st_size,
                        "mtime_utc": dt.datetime.fromtimestamp(st.st_mtime, dt.timezone.utc).isoformat(),
                        "sha256": sha256_file(p),
                        "category": categorize(p.relative_to(root_p).as_posix()),
                    })
                except OSError as exc:
                    skipped.append({"path": str(p), "reason": f"{type(exc).__name__}: {exc}"})
    manifest = {
        "kind": "vsec-inventory",
        "created_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "host_platform": sys.platform,
        "roots": [str(Path(r).resolve()) for r in roots],
        "excluded": [str(e) for e in ex],
        "git_repositories": repos,
        "file_count": len(files),
        "total_bytes": sum(f["size"] for f in files),
        "by_category": {c: sum(1 for f in files if f["category"] == c) for c in sorted({f["category"] for f in files})},
        "files": files,
        "skipped": skipped,
    }
    Path(out).write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest


def snapshot(manifest_path: str, dest: str) -> dict:
    manifest = json.loads(Path(manifest_path).read_text(encoding="utf-8"))
    dest_p = Path(dest)
    if dest_p.exists():
        raise SystemExit(f"destination already exists: {dest_p} (snapshots are never overwritten)")
    dest_p.mkdir(parents=True)
    sums, mismatches = [], []
    roots = sorted({f["root"] for f in manifest["files"]})
    for f in manifest["files"]:
        src = Path(f["root"]) / f["rel"]
        prefix = f"root{roots.index(f['root'])}"
        target = dest_p / prefix / f["rel"]
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, target)
        digest = sha256_file(target)
        if digest != f["sha256"]:
            mismatches.append({"rel": f["rel"], "expected": f["sha256"], "copied": digest})
        sums.append(f"{digest}  {prefix}/{f['rel']}")
        os.chmod(target, stat.S_IREAD)
    (dest_p / "SHA256SUMS").write_text("\n".join(sums) + "\n", encoding="utf-8")
    meta = {
        "kind": "vsec-core-snapshot",
        "created_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "manifest_sha256": sha256_file(Path(manifest_path)),
        "roots": {f"root{i}": r for i, r in enumerate(roots)},
        "git_repositories": manifest["git_repositories"],
        "file_count": len(sums),
        "hash_mismatches": mismatches,
    }
    (dest_p / "SNAPSHOT.json").write_text(json.dumps(meta, indent=2), encoding="utf-8")
    for name in ("SHA256SUMS", "SNAPSHOT.json"):
        os.chmod(dest_p / name, stat.S_IREAD)
    return meta


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    inv = sub.add_parser("inventory")
    inv.add_argument("--root", action="append", required=True)
    inv.add_argument("--exclude", action="append", default=[])
    inv.add_argument("--out", required=True)
    snap = sub.add_parser("snapshot")
    snap.add_argument("--manifest", required=True)
    snap.add_argument("--dest", required=True)
    a = ap.parse_args(argv)
    if a.cmd == "inventory":
        m = inventory(a.root, a.exclude, a.out)
        print(json.dumps({k: m[k] for k in ("file_count", "total_bytes", "by_category")}, indent=2))
    else:
        m = snapshot(a.manifest, a.dest)
        print(json.dumps({k: m[k] for k in ("file_count", "hash_mismatches")}, indent=2))
        if m["hash_mismatches"]:
            return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
