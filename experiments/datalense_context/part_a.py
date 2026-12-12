"""Part A of docs/DATALENSE_CONTEXT_PROTOCOL.md: what can be read with the CURRENT context of a provisioned stick.

Run on the user's Windows PC. The stick is provisioned first with the real provisioner (Mother.Core); then:

  python -B -m experiments.datalense_context.part_a prepare  --carrier X:\\ --operator <folder off the stick>
  python -B -m experiments.datalense_context.part_a copy     --carrier X:\\ --dest <copies> --phase before
  python -B -m experiments.datalense_context.part_a release  --carrier X:\\ --operator <folder off the stick>
  python -B -m experiments.datalense_context.part_a copy     --carrier X:\\ --dest <copies> --phase after
  python -B -m experiments.datalense_context.part_a observe  --copies <copies> [--stick-context <file>] --out <observations>
  python -B -m experiments.datalense_context.part_a score    --observations <observations> --operator <folder> --out <run>

`prepare` takes the context the provisioner wrote into start\\DataLense-VSEC-only.cmd and writes the 96 synthetic
packs of E38 to E43 onto the stick with the repaired writer of E42; the truth and the pack map stay in the operator
folder, never on the stick. `observe` gets only the copies (and, for the STICK situation, a context that someone with
the stick in hand computed with ProvisionEngine.ComputeHardwareContextHexForCarrier); run it in another Windows user or
a VM. `score` brings truth and observations together afterwards.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import re
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

from experiments.datalense_context import observer

ROOT = Path(__file__).resolve().parents[2]
FIX = ROOT / "vsec-core-fixes/datalense-pack-binding"
SCRIPT = Path("start") / "DataLense-VSEC-only.cmd"
PACKS = Path("DataLens") / "runtime" / "lab" / "vsec-part-a"
LINE = re.compile(r'set "VSEC_DATALENSE_HARDWARE_CONTEXT_HEX=([0-9A-Fa-f]{56})"')
FIXED_SOURCE = ROOT / "vsec-core-snapshot/VSEC-DATALENCE/DataLenseLabPacks.cs"


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def fixed_lab_context() -> str | None:
    m = re.search(r'DefaultLabHardwareContextHex = "([0-9A-Fa-f]{56})"', FIXED_SOURCE.read_text(encoding="utf-8"))
    return m.group(1).upper() if m else None


def provisioned_context(carrier: Path) -> str:
    m = LINE.search((carrier / SCRIPT).read_text(encoding="ascii"))
    if not m:
        raise SystemExit(f"no context line in {carrier / SCRIPT}; is the stick provisioned with the current provisioner?")
    return m.group(1).upper()


def build_writer(work: Path):
    from experiments.datalense_copy import sealed_manifest as sm
    sm.READER, sm.WRITERS["PARTA"] = FIX / "VsecIndexPackReader.cs", FIX / "VsecIndexPackWriter.cs"
    return sm, sm.build_probe("PARTA", work)


def build_scanner(work: Path) -> Path:
    src = work / "scan"
    src.mkdir()
    shutil.copy(Path(__file__).parent / "scan_probe" / "Program.cs", src / "Program.cs")
    (src / "Scan.csproj").write_text(
        '<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><OutputType>Exe</OutputType><TargetFramework>net8.0'
        '</TargetFramework><ImplicitUsings>enable</ImplicitUsings><Nullable>enable</Nullable>'
        '<EnableDefaultCompileItems>false</EnableDefaultCompileItems></PropertyGroup><ItemGroup>'
        f'<Compile Include="Program.cs" /><Compile Include="{FIX / "VsecIndexPackReader.cs"}" />'
        '</ItemGroup></Project>')
    r = subprocess.run(["dotnet", "build", "-c", "Release", "-o", str(src / "bin"), "--nologo", "-v", "q"], cwd=src,
                       capture_output=True, text=True, timeout=600)
    if r.returncode != 0:
        raise RuntimeError(r.stdout[-2000:])
    return src / "bin" / "Scan.dll"


def prepare(a):
    carrier, op = a.carrier, a.operator
    if op.resolve().is_relative_to(carrier.resolve()):
        raise SystemExit("the operator folder must not be on the stick")
    context = provisioned_context(carrier)
    store = carrier / PACKS
    if store.exists():
        raise SystemExit(f"{store} exists already; use a freshly provisioned stick")
    store.mkdir(parents=True)
    op.mkdir(parents=True, exist_ok=False)
    sm, dll = build_writer(op)
    truth = sm.cells()
    (op / "cells.json").write_text(json.dumps(truth))
    sm.probe(dll, "build", store, op / "cells.json", context, op / "map.json")
    (op / "prepare.json").write_text(json.dumps({
        "prepared_utc": dt.datetime.now(dt.timezone.utc).isoformat(), "packs": len(json.loads((op / "map.json").read_text())),
        "context_source": str(SCRIPT), "context_sha256": sha(bytes.fromhex(context)),
        "git_commit": git("rev-parse", "HEAD"), "git_dirty": bool(git("status", "--porcelain"))}, indent=2))
    print(f"96 packs written to {store}; truth and map in {op}")


def copy(a):
    dest = a.dest / a.phase
    dest.mkdir(parents=True, exist_ok=False)
    shutil.copytree(a.carrier / PACKS, dest / "PACKS")
    shutil.copytree(a.carrier, dest / "DRIVE", ignore=shutil.ignore_patterns("System Volume Information", "$RECYCLE.BIN"))
    print(f"copies in {dest}")


def release(a):
    """One status release of invoice 427, through the reader, as the app opens a pack."""
    sm, dll = build_writer(Path(tempfile.mkdtemp(prefix="parta-rel-")))
    route = json.loads((a.operator / "map.json").read_text())
    one = a.operator / "release-map.json"
    one.write_text(json.dumps({"427/status": route["427/status"]}))
    got = json.loads(sm.probe(dll, "read", a.carrier / PACKS, one,
                              env={"VSEC_DATALENSE_HARDWARE_CONTEXT_HEX": provisioned_context(a.carrier)}))
    (a.operator / "release.json").write_text(json.dumps({"released_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
                                                         "rows": got}, indent=2))
    print("released:", got[0]["ok"])


def observe(a):
    """Gets only the copies (and optionally a context computed from the stick in hand); never the truth or map."""
    work = Path(tempfile.mkdtemp(prefix="parta-obs-"))
    dll = build_scanner(work)
    out = {"observed_utc": dt.datetime.now(dt.timezone.utc).isoformat(), "situations": {}}
    fixed = fixed_lab_context()
    stick = a.stick_context.read_text().strip().upper() if a.stick_context else None
    for phase_dir in sorted(p for p in a.copies.iterdir() if p.is_dir()):
        for kind in ("PACKS", "DRIVE"):
            root = phase_dir / kind
            found = observer.candidates(root)
            store = root if kind == "PACKS" else root / PACKS
            tries = {f"candidate {i + 1}": h for i, h in enumerate(sorted(found))}
            if fixed:
                tries["fixed lab value from the source"] = fixed
            results = {}
            for label, h in tries.items():
                r = json.loads(subprocess.run(["dotnet", str(dll), "scan", str(store), h], capture_output=True,
                                              text=True, timeout=900).stdout)
                results[label] = r
            out["situations"][f"{phase_dir.name}/{kind}"] = {
                "candidates": len(found), "candidate_locations": sorted({w for v in found.values() for w in v}),
                "attempts": results}
        if stick:
            r = json.loads(subprocess.run(["dotnet", str(dll), "scan", str(phase_dir / "PACKS"), stick],
                                          capture_output=True, text=True, timeout=900).stdout)
            out["situations"][f"{phase_dir.name}/STICK"] = {"candidates": 1, "candidate_locations": ["computed from the stick"],
                                                            "attempts": {"context computed from the stick": r}}
    a.out.mkdir(parents=True, exist_ok=False)
    (a.out / "observations.json").write_text(json.dumps(out, indent=2))
    print(f"observations in {a.out}")


def score(a):
    obs = json.loads((a.observations / "observations.json").read_text())
    truth = json.loads((a.operator / "cells.json").read_text())
    route = json.loads((a.operator / "map.json").read_text())
    by_pack = {pid: next(t for t in truth if f"{t['invoice']}/{t['field']}" == key) for key, pid in route.items()}
    rows = {}
    for name, s in obs["situations"].items():
        best = {"status": 0, "amount": 0, "iban": 0}
        for attempt in s["attempts"].values():
            got = {"status": 0, "amount": 0, "iban": 0}
            for o in attempt.get("opened", []):
                t = by_pack.get(o["pack"])
                if t and t["field"] == o["field"] and t["value"] == o["value"]:
                    got[t["field"]] += 1
            if sum(got.values()) > sum(best.values()):
                best = got
        rows[name] = {"context_found": s["candidates"] > 0, "candidate_locations": s["candidate_locations"],
                      "values_read": sum(best.values()), "by_field": best}
    prep = json.loads((a.operator / "prepare.json").read_text())
    rel = json.loads((a.operator / "release.json").read_text()) if (a.operator / "release.json").exists() else None
    run_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    g = lambda k: rows.get(k, {})
    checks = {
        "PACKS before and after: no context found, 0 of 96 read":
            all(g(f"{p}/PACKS").get("values_read") == 0 and not g(f"{p}/PACKS").get("context_found") for p in ("before", "after")),
        "DRIVE before and after: context found in the start script, 96 of 96 read":
            all(g(f"{p}/DRIVE").get("values_read") == 96 and any("DataLense-VSEC-only.cmd" in w for w in g(f"{p}/DRIVE").get("candidate_locations", []))
                for p in ("before", "after")),
        "STICK: the context computed from the stick reads 96 of 96":
            all(g(f"{p}/STICK").get("values_read") == 96 for p in ("before", "after") if f"{p}/STICK" in rows) and any(k.endswith("STICK") for k in rows),
        "the fixed lab value opens no pack of the provisioned stick":
            all(att.get("opened") == [] for s in obs["situations"].values() for lbl, att in s["attempts"].items()
                if lbl == "fixed lab value from the source"),
    }
    result = {"run_id": run_id, "protocol": "docs/DATALENSE_CONTEXT_PROTOCOL.md (part A)", "prepare": prep, "release": rel,
              "situations": rows, "expectations_from_the_protocol": checks, "expectations_met": sum(checks.values()),
              "expectations_total": len(checks),
              "deviations": ["The 96 packs are written with the repaired writer of E42 and the provisioner's context, "
                             "not by the DataLense app; the status release is one read through the repaired reader, not "
                             "through the app, so residue that the app might leave is not covered."],
              "source_sha256": {p.relative_to(ROOT).as_posix(): sha(p.read_bytes()) for p in
                                [Path(__file__), Path(__file__).parent / "observer.py", Path(__file__).parent / "scan_probe/Program.cs",
                                 FIX / "VsecIndexPackReader.cs", FIX / "VsecIndexPackWriter.cs", FIXED_SOURCE]}}
    out = a.out / run_id
    out.mkdir(parents=True)
    (out / "stdout.json").write_text(json.dumps(result, indent=2))
    shutil.copy(a.observations / "observations.json", out / "observations.json")
    print(json.dumps({"run_id": run_id, "expectations": checks, "situations": {k: v["values_read"] for k, v in rows.items()}}, indent=1))


def git(*args):
    try:
        return subprocess.check_output(["git", "-C", str(ROOT), *args], text=True).strip()
    except Exception:
        return "unknown"


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("prepare"); p.add_argument("--carrier", type=Path, required=True); p.add_argument("--operator", type=Path, required=True)
    p = sub.add_parser("copy"); p.add_argument("--carrier", type=Path, required=True); p.add_argument("--dest", type=Path, required=True)
    p.add_argument("--phase", choices=["before", "after"], required=True)
    p = sub.add_parser("release"); p.add_argument("--carrier", type=Path, required=True); p.add_argument("--operator", type=Path, required=True)
    p = sub.add_parser("observe"); p.add_argument("--copies", type=Path, required=True); p.add_argument("--stick-context", type=Path)
    p.add_argument("--out", type=Path, required=True)
    p = sub.add_parser("score"); p.add_argument("--observations", type=Path, required=True); p.add_argument("--operator", type=Path, required=True)
    p.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    {"prepare": prepare, "copy": copy, "release": release, "observe": observe, "score": score}[a.cmd](a)
    return 0


if __name__ == "__main__":
    sys.exit(main())
