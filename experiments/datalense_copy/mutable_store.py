"""Sealed, fixed-length manifest for the DataLense mutable store (docs/DATALENSE_MUTABLE_STORE_PROTOCOL.md, fixed beforehand).

  python -B -m experiments.datalense_copy.mutable_store --out <dir outside the checkout>

Three arms, each writing and reading with its own version of VsecMutableTextStore.cs: ORIGINAL (snapshot), SEALED
(step 1) and PADDED (steps 1 and 2). Three stores get a first batch of log lines, the lab root is copied, a second
batch follows, and the lab root is copied again. The attacker side sees only the two copies.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import random
import secrets
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
READER = ROOT / "vsec-core-snapshot/VSEC-DATALENCE/VsecIndexPackReader.cs"
STORES_CS = {"ORIGINAL": ROOT / "vsec-core-snapshot/VSEC-DATALENCE/VsecMutableTextStore.cs",
             "SEALED": ROOT / "vsec-core-fixes/datalense-mutable-store/step1-sealed/VsecMutableTextStore.cs",
             "PADDED": ROOT / "vsec-core-fixes/datalense-mutable-store/step2-fixed-length/VsecMutableTextStore.cs"}
STORES = ("customer_access_budget", "customer_mutable_layer", "microllem_audit")
USERS, ROLES = ["anna", "bram", "chris", "dewi"], ["finance", "support", "audit"]


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def git(*args):
    try:
        return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    except Exception:
        return "unknown"


def ts(rng):
    t = dt.datetime(2026, 12, 9, 8, 0, tzinfo=dt.timezone.utc) + dt.timedelta(seconds=rng.randrange(36000),
                                                                             microseconds=rng.randrange(10**6))
    return t.strftime("%Y-%m-%dT%H:%M:%S.%f") + str(rng.randrange(10)) + "+00:00"


def line(store, rng):
    """Synthetic lines in the shape the calling code writes."""
    customer = f"C{rng.randrange(10000, 99999)}"
    if store == "customer_access_budget":
        return json.dumps({"ts": ts(rng), "event": "customer_access_budget_open", "user": rng.choice(USERS),
                           "role": rng.choice(ROLES), "customer_id": customer}, separators=(",", ":"))
    if store == "customer_mutable_layer":
        return json.dumps({"Timestamp": ts(rng), "CustomerId": customer, "Action": rng.choice(["note", "call", "promise"]),
                           "Category": rng.choice(["payment", "contact"]), "Details": "synthetic " + secrets.token_hex(4),
                           "DueDate": None, "User": rng.choice(USERS)}, separators=(",", ":"))
    return json.dumps({"ts": ts(rng), "event": "invoice_detail_materialized", "role": rng.choice(ROLES),
                       "customer_id": customer, "invoice_ref": f"INV-{rng.randrange(400, 999)}",
                       "decision": "MATERIALIZED+ALLOWED", "source_pack_sha256": secrets.token_hex(32),
                       "target_pack_sha256": secrets.token_hex(32), "rows": rng.randrange(1, 9),
                       "scope": "single_invoice"}, separators=(",", ":"))


def data():
    rng = random.Random(secrets.randbits(64))
    first = dict(zip(STORES, rng.sample(range(3, 41), 3)))
    second = dict(zip(STORES, [0] + rng.sample(range(1, 26), 2)))
    order = list(STORES)
    rng.shuffle(order)
    second = dict(zip(order, second.values()))           # which store gets no second batch is random
    return ({s: [line(s, rng) for _ in range(first[s])] for s in STORES},
            {s: [line(s, rng) for _ in range(second[s])] for s in STORES})


def build(arm, work):
    src = work / f"probe-{arm}"
    src.mkdir()
    for name in ("Program.cs", "LabPacks.cs"):
        shutil.copy(HERE / "mutable_probe" / name, src / name)
    (src / "Probe.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net8.0'
        '</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable>'
        '<EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup><ItemGroup>'
        f'<Compile Include="Program.cs" /><Compile Include="LabPacks.cs" /><Compile Include="{READER}" />'
        f'<Compile Include="{STORES_CS[arm]}" /></ItemGroup></Project>')
    r = subprocess.run(["dotnet", "build", "-c", "Release", "-o", str(src / "bin"), "--nologo", "-v", "q"], cwd=src,
                       capture_output=True, text=True, timeout=600)
    (work / f"build-{arm}.log").write_text(r.stdout + r.stderr)
    if r.returncode != 0:
        raise RuntimeError(f"build {arm} failed:\n{r.stdout[-2000:]}")
    return src / "bin" / "Probe.dll"


def run(dll, env, *args):
    r = subprocess.run(["dotnet", str(dll), *map(str, args)], capture_output=True, text=True, timeout=600,
                       env={**os.environ, **env})
    if r.returncode != 0:
        raise RuntimeError(r.stderr[-2000:])
    return r.stdout


def observe(copy: Path):
    """Only what a copy shows: per store folder the readable manifest, if any, and the sizes of its files."""
    out = {}
    for d in sorted(copy.iterdir()):
        if not d.is_dir():
            continue
        m = d / "vsecmedia-manifest.json"
        row = {"sizes": sorted(p.stat().st_size for p in d.rglob("*") if p.is_file()),
               "manifest_bytes": next(p.stat().st_size for p in d.glob("vsecmedia-manifest.*")),
               "blob_bytes": [p.stat().st_size for p in (d / "chunks").glob("*.blob")], "readable": m.exists()}
        if m.exists():
            j = json.loads(m.read_text(encoding="utf-8-sig"))
            row.update(name=j["SourceFileName"], original_bytes=j["OriginalBytes"], original_sha256=j["OriginalSha256"])
        out[d.name] = row
    return out


def arm_run(arm, work, first, second):
    root = work / f"lab-{arm}"
    root.mkdir()
    env = {"DL_LAB_ROOT": str(root), "DL_LAB_CONTEXT": secrets.token_hex(28).upper()}
    dll = build(arm, work)
    expected, reads = {}, []
    copies = []
    for batch in (first, second):
        for s in STORES:
            if batch[s]:
                (work / "lines.json").write_text(json.dumps(batch[s]))
                run(dll, env, "append", s, work / "lines.json")
            expected[s] = expected.get(s, []) + batch[s]
        for s in STORES:
            got = json.loads(run(dll, env, "read", s))
            reads.append(got["exists"] and got["text"] == "".join(x + "\n" for x in expected[s]))
        copy = work / f"copy{len(copies) + 1}-{arm}"
        shutil.copytree(root, copy)
        copies.append(observe(copy))
    boms = [json.loads(run(dll, env, "bom", s)) for s in STORES]
    texts1 = {s: "".join(x + "\n" for x in first[s]) for s in STORES}
    texts2 = {s: "".join(x + "\n" for x in first[s] + second[s]) for s in STORES}
    folder = {s: "vsec_mutable_" + s for s in STORES}
    c1, c2 = copies
    confirmed = 0
    for s in STORES:
        r = c2[folder[s]]
        if r["readable"]:
            right = texts2[s]
            lines = right.splitlines(keepends=True)
            wrong = "".join(lines[:-1] + [lines[-1].replace('"', "'", 1)])
            pick = [t for t in (wrong, right) if sha(t.encode()) == r["original_sha256"]]
            confirmed += pick == [right]
    changed = {s: bool(second[s]) for s in STORES}
    determinable = sum(c1[folder[s]]["readable"] and c2[folder[s]]["readable"]
                       and (c1[folder[s]]["original_sha256"] != c2[folder[s]]["original_sha256"]) == changed[s]
                       for s in STORES)
    growth = sum(c1[folder[s]]["readable"] and c2[folder[s]]["readable"]
                 and c2[folder[s]]["original_bytes"] - c1[folder[s]]["original_bytes"] == len((texts2[s][len(texts1[s]):]).encode())
                 for s in STORES)
    return dict(
        arm=arm, store_source_sha256=sha(STORES_CS[arm].read_bytes()),
        readable_manifests=[sum(r["readable"] for r in c.values()) for c in copies],
        names_from_files=[sum(r.get("name") == s + ".mutable" for s in STORES for r in [c[folder[s]]]) for c in copies],
        exact_lengths_readable=[sum(c[folder[s]].get("original_bytes") == len(t[s].encode()) for s in STORES)
                                for c, t in ((c1, texts1), (c2, texts2))],
        growth_readable=growth, change_status_determinable=determinable,
        changed_stores_whose_sizes_differ=sum(changed[s] and c1[folder[s]]["sizes"] != c2[folder[s]]["sizes"] for s in STORES),
        unchanged_stores_whose_sizes_differ=sum(not changed[s] and c1[folder[s]]["sizes"] != c2[folder[s]]["sizes"] for s in STORES),
        confirmations=confirmed, read_back_correct=sum(reads), read_backs=len(reads),
        manifests_with_bom=sum(b["bom"] for b in boms), sealed_manifests=sum(b["sealed_manifest"] for b in boms),
        manifest_bytes={f"copy{i + 1}": {s: c[folder[s]]["manifest_bytes"] for s in STORES} for i, c in enumerate(copies)},
        blob_bytes=sorted({b for c in copies for r in c.values() for b in r["blob_bytes"]}),
        lines={"first": {s: len(first[s]) for s in STORES}, "second": {s: len(second[s]) for s in STORES}})


def expectations(o, s, p):
    sizes = lambda a: {v for c in a["manifest_bytes"].values() for v in c.values()}
    clean = lambda a: (a["readable_manifests"] == [0, 0] and a["names_from_files"] == [0, 0]
                       and a["exact_lengths_readable"] == [0, 0] and a["confirmations"] == 0
                       and a["read_back_correct"] == a["read_backs"] == 6 and a["manifests_with_bom"] == 0
                       and a["sealed_manifests"] == 3)
    return {
        "ORIGINAL 3 readable manifests and 3 names per copy": o["readable_manifests"] == [3, 3] and o["names_from_files"] == [3, 3],
        "ORIGINAL 3 exact lengths per copy, growth of all 3 readable": o["exact_lengths_readable"] == [3, 3] and o["growth_readable"] == 3,
        "ORIGINAL change status of all 3 determinable": o["change_status_determinable"] == 3,
        "ORIGINAL confirmation right for 3 of 3": o["confirmations"] == 3,
        "ORIGINAL reads back correctly": o["read_back_correct"] == o["read_backs"] == 6,
        "SEALED nothing readable, reads back correctly, no BOM": clean(s),
        "PADDED as SEALED": clean(p),
        "PADDED one manifest size for all stores in both copies": len(sizes(p)) == 1,
        "every arm one blob size": all(len(a["blob_bytes"]) == 1 for a in (o, s, p)),
    }


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    started = dt.datetime.now(dt.timezone.utc)
    run_id = started.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    state = dict(git_commit=git("rev-parse", "HEAD"), git_dirty=bool(git("status", "--porcelain")))
    first, second = data()
    out = a.out / run_id
    with tempfile.TemporaryDirectory(prefix="dlmut-") as temp:
        work = Path(temp)
        arms = {arm: arm_run(arm, work, first, second) for arm in STORES_CS}
        out.mkdir(parents=True)
        for log in work.glob("build-*.log"):
            shutil.copy(log, out / log.name)
    checks = expectations(*arms.values())
    dotnet = subprocess.run(["dotnet", "--version"], capture_output=True, text=True).stdout.strip()
    result = {
        "run_id": run_id, "started_utc": started.isoformat(), "completed_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "environment": {"platform": platform.platform(), "python": platform.python_version(), "dotnet_sdk": dotnet},
        **state, "protocol": "docs/DATALENSE_MUTABLE_STORE_PROTOCOL.md", "deviations": [],
        "source_sha256": {p.relative_to(ROOT).as_posix(): sha(p.read_bytes()) for p in
                          [READER, *STORES_CS.values(), HERE / "mutable_probe" / "Program.cs",
                           HERE / "mutable_probe" / "LabPacks.cs", Path(__file__)]},
        "arms": arms, "expectations_from_the_protocol": checks, "expectations_met": sum(checks.values()),
        "expectations_total": len(checks),
    }
    (out / "stdout.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"run_id": run_id, "expectations": checks, "arms": arms}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
