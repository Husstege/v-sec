"""DataLense sealed-manifest repair of E38 (docs/DATALENSE_SEALED_MANIFEST_PROTOCOL.md, fixed before this code).

  python -B -m experiments.datalense_copy.sealed_manifest --out <dir outside the checkout>

Two arms with the unchanged snapshot reader: ORIGINAL (snapshot writer) and SEALED (repaired writer in
vsec-core-fixes/datalense-sealed-manifest/). The probe is built in a temporary folder, so the checkout stays clean.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import itertools
import json
import os
import platform
import secrets
import shutil
import subprocess
import sys
import tempfile
import time
import uuid
from collections import Counter, defaultdict
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
READER = ROOT / "vsec-core-snapshot/VSEC-DATALENCE/VsecIndexPackReader.cs"
WRITERS = {"ORIGINAL": ROOT / "vsec-core-snapshot/VSEC-DATALENCE/VsecIndexPackWriter.cs",
           "SEALED": ROOT / "vsec-core-fixes/datalense-sealed-manifest/VsecIndexPackWriter.cs"}
PAYLOAD = 256 * 1024
MARKER = b"# VSEC_DATALENSE_INDEX_PADDING\n"
STATUSES = ["SETTLED", "PENDING", "ON_HOLD", "OVERDUE", "PAID", "OPEN", "CLOSED", "UNPAID", "DRAFT", "CANCELLED",
            "PARTIAL", "DISPUTED", "REFUNDED", "VOID", "SENT", "DUE", "LATE", "APPROVED", "REJECTED", "ON HOLD"]
AMOUNTS = [f"EUR {e}.{c:02d}" for e in range(10000) for c in range(100)]


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def git(*args):
    try:
        return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True, check=True).stdout.strip()
    except Exception:
        return "unknown"


def cells():
    """The synthetic invoice data of E38: 32 invoices, four statuses eight times each, distinct amounts, random ibans."""
    rng = secrets.SystemRandom()
    statuses = ["SETTLED"] * 7 + ["PENDING", "ON_HOLD", "OVERDUE"] * 8
    rng.shuffle(statuses)
    rows = []
    for invoice, (state, cents) in enumerate(zip(["SETTLED"] + statuses, rng.sample(range(10000, 100000), 32)), 427):
        for field, value in (("status", state), ("amount", f"EUR {cents // 100}.{cents % 100:02d}"),
                             ("iban", "TEST-" + secrets.token_hex(12).upper())):
            rows.append(dict(invoice=invoice, field=field, value=value))
    return rows


def build_probe(arm, work: Path) -> Path:
    src = work / f"probe-{arm}"
    src.mkdir()
    shutil.copy(HERE / "probe" / "Program.cs", src / "Program.cs")
    (src / "Probe.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net8.0'
        '</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable>'
        '<EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup><ItemGroup>'
        f'<Compile Include="Program.cs" /><Compile Include="{READER}" /><Compile Include="{WRITERS[arm]}" />'
        '</ItemGroup></Project>')
    r = subprocess.run(["dotnet", "build", "-c", "Release", "-o", str(src / "bin"), "--nologo", "-v", "q"], cwd=src,
                       capture_output=True, text=True, timeout=600)
    (work / f"build-{arm}.log").write_text(r.stdout + r.stderr)
    if r.returncode != 0:
        raise RuntimeError(f"build {arm} failed:\n{r.stdout[-2000:]}")
    return src / "bin" / "Probe.dll"


def probe(dll, *args, env=None):
    r = subprocess.run(["dotnet", str(dll), *map(str, args)], capture_output=True, text=True, timeout=600,
                       env={**os.environ, **(env or {})})
    if r.returncode != 0:
        raise RuntimeError(r.stderr[-2000:])
    return r.stdout


def padded(csv: bytes) -> bytes:
    """The writer's padding: the CSV, a marker line, then '#' up to 256 KiB."""
    return csv + MARKER + b"#" * (PAYLOAD - len(csv) - len(MARKER))


def attack(store: Path):
    """Uses only the store: whatever manifest is readable. Returns per pack what the attacker learned."""
    learned = {}
    by_original, by_plain = defaultdict(list), defaultdict(list)
    for pack in sorted(p for p in store.iterdir() if p.is_dir()):
        m = pack / "vsecmedia-manifest.json"
        row = dict(readable=m.exists())
        if m.exists():
            j = json.loads(m.read_bytes().decode("utf-8-sig"))
            row.update(source=j["source_file_name"], original_sha256=j["original_sha256"],
                       original_bytes=j["original_bytes"], plain_sha256=j["chunks"][0]["plain_sha256"])
            field = j["source_file_name"].split("_")[2].removesuffix(".csv")
            row["field_from_name"] = field
            by_original[(field, j["original_sha256"])].append(pack.name)
            by_plain[(field, j["chunks"][0]["plain_sha256"], j["original_bytes"])].append(pack.name)
        learned[pack.name] = row
    t0 = time.time()
    for field, candidates in (("status", STATUSES), ("amount", AMOUNTS)):
        wanted_original = {h for f, h in by_original if f == field}
        wanted_plain = {(h, n) for f, h, n in by_plain if f == field}
        lengths = {n for _, n in wanted_plain}
        for value in candidates:
            csv = f"field,value\n{field},{value}\n".encode()
            h = sha(csv)
            if h in wanted_original:
                for pid in by_original[(field, h)]:
                    learned[pid].setdefault("via_original", value)
            if len(csv) in lengths:          # the plain route is only tried at a length the manifest shows
                p = sha(padded(csv))
                if (p, len(csv)) in wanted_plain:
                    for pid in by_plain[(field, p, len(csv))]:
                        learned[pid].setdefault("via_plain", value)
    return learned, round(time.time() - t0, 2)


def arm_run(arm, work: Path, truth_rows):
    store, mapfile = work / f"store-{arm}", work / f"map-{arm}.json"
    store.mkdir()
    context = secrets.token_hex(28).upper()
    (work / f"cells-{arm}.json").write_text(json.dumps(truth_rows))
    dll = build_probe(arm, work)
    probe(dll, "build", store, work / f"cells-{arm}.json", context, mapfile)
    route = json.loads(mapfile.read_text())
    truth = {route[f"{t['invoice']}/{t['field']}"]: t for t in truth_rows}
    reads = json.loads(probe(dll, "read", store, mapfile, env={"VSEC_DATALENSE_HARDWARE_CONTEXT_HEX": context}))
    boms = json.loads(probe(dll, "bom", store, context))
    learned, attack_seconds = attack(store)
    files = [p for p in store.rglob("*") if p.is_file()]
    needles = {t["value"].encode() for t in truth_rows}
    literal = {k for p in files for k in needles if k in p.read_bytes() or k in str(p.relative_to(store)).encode()}
    by_name = sum(r.get("source") == f"invoice_{truth[pid]['invoice']}_{truth[pid]['field']}.csv" for pid, r in learned.items())
    recovered = {}
    for route_name in ("via_original", "via_plain"):
        per = {f: {"recovered": 0, "correct": 0} for f in ("status", "amount", "iban")}
        for pid, r in learned.items():
            if route_name in r:
                per[truth[pid]["field"]]["recovered"] += 1
                per[truth[pid]["field"]]["correct"] += r[route_name] == truth[pid]["value"]
        recovered[route_name] = per
    key = {}
    for pid in learned:
        r = learned[pid]
        if r["readable"]:
            key[pid] = ("o", r["original_sha256"])
        else:
            blob = next((store / pid / "chunks").glob("*.blob")).read_bytes()
            key[pid] = ("b", sha(blob), sha((store / pid / "vsecmedia-manifest.blob").read_bytes()))
    pairs = list(itertools.combinations(learned, 2))
    eq = lambda a, b: truth[a]["value"] == truth[b]["value"]
    linked = [(a, b) for a, b in pairs if key[a] == key[b]]
    sizes = defaultdict(Counter)
    for pid in learned:
        m = next((store / pid).glob("vsecmedia-manifest.*"))
        sizes[m.stat().st_size][truth[pid]["field"]] += 1
    reads_ok = sum(r["ok"] and r["value"] == next(t["value"] for t in truth_rows
                                                     if f"{t['invoice']}/{t['field']}" == r["key"]) for r in reads)
    errors = Counter(r.get("error", "").split(":")[0] for r in reads if not r["ok"])
    return dict(arm=arm, writer_sha256=sha(WRITERS[arm].read_bytes()), packs=len(learned), files=len(files),
                readable_manifests=sum(r["readable"] for r in learned.values()), objects_identified_by_name=by_name,
                literal_values_found=len(literal), distinct_values=len(needles), recovered=recovered,
                attack_seconds=attack_seconds, equal_pairs_truth=sum(eq(a, b) for a, b in pairs),
                pairs_linked=len(linked), pairs_linked_correct=sum(eq(a, b) for a, b in linked),
                manifest_bytes_by_field={str(k): dict(v) for k, v in sorted(sizes.items())},
                manifests_with_bom=sum(b["bom"] for b in boms), sealed_manifests=sum(b["sealed_manifest"] for b in boms),
                reader_lookups=len(reads), reader_correct=reads_ok, reader_errors=dict(errors),
                reader_error_example=next((r["error"] for r in reads if not r["ok"]), None))


def expectations(o, s):
    rec = lambda a, route, f: a["recovered"][route][f]["correct"]
    return {
        "ORIGINAL all 96 manifests readable, 96 names": o["readable_manifests"] == 96 and o["objects_identified_by_name"] == 96,
        "ORIGINAL via original_sha256 32 statuses and 32 amounts, 0 ibans":
            (rec(o, "via_original", "status"), rec(o, "via_original", "amount"), rec(o, "via_original", "iban")) == (32, 32, 0),
        "ORIGINAL via plain_sha256 the same counts":
            (rec(o, "via_plain", "status"), rec(o, "via_plain", "amount"), rec(o, "via_plain", "iban")) == (32, 32, 0),
        "ORIGINAL 112 equal pairs linked": o["pairs_linked"] == o["pairs_linked_correct"] == o["equal_pairs_truth"] == 112,
        "ORIGINAL manifests carry a BOM": o["manifests_with_bom"] == 96,
        "ORIGINAL the snapshot reader refuses every pack of its own writer": o["reader_correct"] == 0,
        "SEALED 0 readable manifests, 0 names": s["readable_manifests"] == 0 and s["objects_identified_by_name"] == 0,
        "SEALED 0 values recovered by either route":
            all(rec(s, r, f) == 0 and s["recovered"][r][f]["recovered"] == 0
                for r in ("via_original", "via_plain") for f in ("status", "amount", "iban")),
        "SEALED 0 pairs linked": s["pairs_linked"] == 0,
        "SEALED no BOM": s["manifests_with_bom"] == 0 and s["sealed_manifests"] == 96,
        "SEALED the unchanged snapshot reader reads 96 of 96 correctly": s["reader_correct"] == 96,
        "both arms 0 literal values": o["literal_values_found"] == 0 and s["literal_values_found"] == 0,
    }


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    started = dt.datetime.now(dt.timezone.utc)
    run_id = started.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    state = dict(git_commit=git("rev-parse", "HEAD"), git_dirty=bool(git("status", "--porcelain")))
    out = a.out / run_id
    truth_rows = cells()
    with tempfile.TemporaryDirectory(prefix="dlseal-") as temp:
        work = Path(temp)
        arms = {arm: arm_run(arm, work, truth_rows) for arm in ("ORIGINAL", "SEALED")}
        out.mkdir(parents=True)
        for log in work.glob("build-*.log"):
            shutil.copy(log, out / log.name)
    checks = expectations(arms["ORIGINAL"], arms["SEALED"])
    dotnet = subprocess.run(["dotnet", "--version"], capture_output=True, text=True).stdout.strip()
    result = {
        "run_id": run_id, "started_utc": started.isoformat(), "completed_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "environment": {"platform": platform.platform(), "python": platform.python_version(), "dotnet_sdk": dotnet},
        **state, "protocol": "docs/DATALENSE_SEALED_MANIFEST_PROTOCOL.md",
        "deviations": ["The plain_sha256 route tries a candidate only at a CSV length the readable manifest shows "
                       "(original_bytes), because hashing every candidate padded to 256 KiB is slow; this uses only "
                       "readable data and changes no count of the original_sha256 route."],
        "source_sha256": {p.relative_to(ROOT).as_posix(): sha(p.read_bytes()) for p in
                          [READER, *WRITERS.values(), HERE / "probe" / "Program.cs", Path(__file__)]},
        "arms": arms, "expectations_from_the_protocol": checks, "expectations_met": sum(checks.values()),
        "expectations_total": len(checks),
    }
    (out / "stdout.json").write_text(json.dumps(result, indent=2) + "\n")
    print(json.dumps({"run_id": run_id, "expectations": checks,
                      "arms": {k: {x: v[x] for x in ("readable_manifests", "recovered", "pairs_linked", "reader_correct",
                                                     "manifests_with_bom", "manifest_bytes_by_field")}
                               for k, v in arms.items()}}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
