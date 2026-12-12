"""Repairs of the review findings (docs/REVIEW_REPAIRS_PROTOCOL.md, fixed before this code).

  python -B -m experiments.review_checks.run --out <dir outside the checkout>

Runs every probe against the code before the repairs (ORIGINAL: commit d06e761, unpacked with git archive into a
temporary folder) and after (REPAIRED: this checkout), then the regression of E15, E34 (ES256 and ML-DSA-65), E39,
E40 and E41, and the test suite.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import os
import platform
import secrets
import shutil
import subprocess
import sys
import tarfile
import tempfile
import uuid
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parents[1]
ORIGINAL_COMMIT = "d06e761b3d3249363646c71f60f5cb4836e631db"
REGISTERED = {"E15": "20261205T111239Z-2b8a035d", "E34_ES256": "20261207T102119Z-97b054c8",
              "E34_ML-DSA-65": "20261207T104120Z-a27e90e6", "E39": "20261209T145654Z-f5cd1013",
              "E40": "20261209T151054Z-d330b1d1", "E41": "20261209T155615Z-d1bf9fbf"}


def sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def git(*args, cwd=ROOT):
    return subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=True).stdout


def unpack_original(dest: Path):
    archive = subprocess.run(["git", "archive", ORIGINAL_COMMIT], cwd=ROOT, capture_output=True, check=True).stdout
    tar = dest.with_suffix(".tar")
    tar.write_bytes(archive)
    with tarfile.open(tar) as t:
        t.extractall(dest, filter="data")
    tar.unlink()


def python_probes(tree: Path, work: Path):
    work.mkdir()
    r = subprocess.run([sys.executable, "-B", str(HERE / "probes.py"), str(work)], cwd=tree, capture_output=True,
                       text=True, timeout=900, env={**os.environ, "PYTHONPATH": str(tree)})
    if r.returncode != 0:
        raise RuntimeError(r.stderr[-3000:])
    return json.loads(r.stdout.strip().splitlines()[-1])


# DataLense probes ------------------------------------------------------------------------------------------------
def datalense_files(tree: Path, repaired: bool):
    if repaired:
        f = tree / "vsec-core-fixes/datalense-pack-binding"
        return dict(writer=f / "VsecIndexPackWriter.cs", reader=f / "VsecIndexPackReader.cs", mutable=f / "VsecMutableTextStore.cs")
    return dict(writer=tree / "vsec-core-fixes/datalense-fixed-manifest-length/VsecIndexPackWriter.cs",
                reader=tree / "vsec-core-snapshot/VSEC-DATALENCE/VsecIndexPackReader.cs",
                mutable=tree / "vsec-core-fixes/datalense-mutable-store/step2-fixed-length/VsecMutableTextStore.cs")


def forged_readable_manifest(target: Path, source: Path, csv: bytes, pack_id: str | None):
    """What someone with write access but no context can do: copy another pack's chunk next to the target and
    describe it in a readable manifest. The padded payload's digest follows from a guessed value (few statuses)."""
    from experiments.datalense_copy.sealed_manifest import padded
    chunk = next((source / "chunks").glob("*.blob"))
    shutil.copy(chunk, target / "chunks" / ("x" + chunk.name))
    manifest = {"chunk_count": 1, "object_blob": None,
                "chunks": [{"index": 0, "relative_path": "chunks/x" + chunk.name, "plain_sha256": sha(padded(csv)),
                            "blob_sha256": sha(chunk.read_bytes())}]}
    if pack_id is not None:
        manifest["pack_id"] = pack_id
    (target / "vsecmedia-manifest.json").write_text(json.dumps(manifest))


def datalense_probes(tree: Path, repaired: bool, work: Path):
    from experiments.datalense_copy import mutable_store as ms
    from experiments.datalense_copy import sealed_manifest as sm
    files = datalense_files(tree, repaired)
    arm = "REPAIRED" if repaired else "ORIGINAL"
    work.mkdir()
    out = {}
    truth = sm.cells()
    sm.READER, sm.WRITERS[arm] = files["reader"], files["writer"]
    (work / "cells.json").write_text(json.dumps(truth))
    dll = sm.build_probe(arm, work)
    value = lambda inv, f: next(t["value"] for t in truth if t["invoice"] == inv and t["field"] == f)

    def store(name):
        s, m = work / name, work / f"{name}.map.json"
        s.mkdir()
        ctx = secrets.token_hex(28).upper()
        sm.probe(dll, "build", s, work / "cells.json", ctx, m)
        return s, m, ctx, json.loads(m.read_text())

    def read(s, m, ctx, extra=None):
        env = {"VSEC_DATALENSE_HARDWARE_CONTEXT_HEX": ctx, **(extra or {})}
        return {r["key"]: r for r in json.loads(sm.probe(dll, "read", s, m, env=env))}

    # A6: two status packs swapped
    s, m, ctx, route = store("swap")
    a, b = route["427/status"], route["428/status"]
    (s / a).rename(s / "tmp")
    (s / b).rename(s / a)
    (s / "tmp").rename(s / b)
    got = read(s, m, ctx)
    out["A6_swapped_pack_read_as_other_invoice"] = got["427/status"]["ok"] and got["427/status"]["value"] == value(428, "status")
    out["A6_swapped_pack_refused"] = not got["427/status"]["ok"]
    # A6: a readable manifest next to the sealed one, pointing to the other invoice's chunk
    s, m, ctx, route = store("beside")
    csv = f"field,value\nstatus,{value(428, 'status')}\n".encode()
    forged_readable_manifest(s / route["427/status"], s / route["428/status"], csv, route["427/status"])
    got = read(s, m, ctx)
    out["A6_readable_manifest_beside_sealed_gave_other_invoice"] = got["427/status"]["ok"] and got["427/status"]["value"] == value(428, "status")
    # A6c: downgrade, the sealed manifest replaced by a readable one
    s, m, ctx, route = store("downgrade")
    target = s / route["427/status"]
    (target / "vsecmedia-manifest.blob").unlink()
    forged_readable_manifest(target, s / route["428/status"], csv, route["427/status"])
    for label, extra in (("without_require_sealed", None), ("with_require_sealed", {"VSEC_DATALENSE_REQUIRE_SEALED": "1"})):
        got = read(s, m, ctx, extra)
        out[f"A6c_downgrade_{label}_gave_other_invoice"] = got["427/status"]["ok"] and got["427/status"]["value"] == value(428, "status")
    # The bound writer and reader still pass the E39/E40 measurement
    if repaired:
        sm.WRITERS["BOUND"] = files["writer"]
        shape = work / "e40shape"
        shape.mkdir()
        r = sm.arm_run("BOUND", shape, truth)
        out["A6_bound_store_reader_correct"] = r["reader_correct"]
        out["A6_bound_store_readable_manifests"] = r["readable_manifests"]
        out["A6_bound_store_manifest_sizes"] = r["manifest_bytes_by_field"]
        out["A6_bound_store_values_recovered"] = sum(v["recovered"] for route_ in r["recovered"].values() for v in route_.values())
    # A6b: mutable store folders swapped
    ms.READER, ms.STORES_CS[arm] = files["reader"], files["mutable"]
    mwork = work / "mutable"
    mwork.mkdir()
    mdll = ms.build(arm, mwork)
    root = mwork / "lab"
    root.mkdir()
    env = {"DL_LAB_ROOT": str(root), "DL_LAB_CONTEXT": secrets.token_hex(28).upper()}
    for name, text in (("customer_access_budget", "budget line"), ("microllem_audit", "audit line")):
        (mwork / "lines.json").write_text(json.dumps([text]))
        ms.run(mdll, env, "append", name, mwork / "lines.json")
    x, y = root / "vsec_mutable_customer_access_budget", root / "vsec_mutable_microllem_audit"
    x.rename(root / "tmp")
    y.rename(x)
    (root / "tmp").rename(y)
    try:
        got = json.loads(ms.run(mdll, env, "read", "customer_access_budget"))
        out["A6b_swapped_store_read_as_other_store"] = got["text"] == "audit line\n"
        out["A6b_swapped_store_refused"] = False
    except RuntimeError as error:
        out["A6b_swapped_store_read_as_other_store"] = False
        out["A6b_swapped_store_refused"] = "belongs to" in str(error)
    return out


# regression ------------------------------------------------------------------------------------------------------
def regression(work: Path):
    out = {}
    jobs = {"E15": ["experiments.vlm_gate.cosign"],
            "E34_ES256": ["experiments.approval_binding.run", "--algorithm", "ES256"],
            "E34_ML-DSA-65": ["experiments.approval_binding.run", "--algorithm", "ML-DSA-65"],
            "E39": ["experiments.datalense_copy.sealed_manifest"], "E40": ["experiments.datalense_copy.manifest_length"],
            "E41": ["experiments.datalense_copy.mutable_store"]}
    for key, cmd in jobs.items():
        d = work / key
        d.mkdir(parents=True)
        r = subprocess.run([sys.executable, "-B", "-m", *cmd, "--out", str(d)], cwd=ROOT, capture_output=True, text=True,
                           timeout=1800)
        run_dir = next((p for p in d.iterdir() if p.is_dir()), None)
        row = {"returncode": r.returncode}
        if run_dir is not None:
            new = json.loads((run_dir / "stdout.json").read_text())
            old = json.loads((ROOT / "results/runs" / REGISTERED[key] / "stdout.json").read_text())
            row.update(expectations_met=new.get("expectations_met"), expectations_total=new.get("expectations_total"),
                       registered_met=old.get("expectations_met"),
                       failed=[k for k, v in (new.get("expectations_from_the_protocol") or {}).items() if not v])
            cmp = subprocess.run([sys.executable, "-B", str(ROOT / "tools/rerun_check.py"), str(ROOT / "results/runs" / REGISTERED[key]),
                                  str(run_dir)], capture_output=True, text=True)
            try:
                c = json.loads(cmp.stdout)
                row.update(equal_to_registered=c.get("equal"), differences=c.get("differences", c.get("different")))
            except json.JSONDecodeError:
                row.update(equal_to_registered=None, compare_error=cmp.stdout[-500:] + cmp.stderr[-500:])
        out[key] = row
    t = subprocess.run([sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider"], cwd=ROOT, capture_output=True,
                       text=True, timeout=1800)
    out["test_suite"] = {"returncode": t.returncode, "summary": t.stdout.strip().splitlines()[-1] if t.stdout else ""}
    return out


def expectations(o, r, reg):
    return {
        "ORIGINAL A1: 2 shares opened by the unapproved key, also 2 through the approval roles":
            o["A1_shares_opened_by_unapproved_key"] == 2 and o["A1_approval_roles_shares_released_to_unapproved_key"] == 2,
        "ORIGINAL A1b: nothing for the right key after a refused attempt": o["A1b_shares_to_the_right_key_after_a_refused_attempt"] == 0,
        "ORIGINAL A2: 5 released, A2b: both prepares accepted":
            o["A2_units_released_with_one_unit_of_budget_left"] == 5 and o["A2b_prepares_accepted_with_one_nonce"] == 2,
        "ORIGINAL A3: replays accepted": o["A3_old_unfreeze_replayed_accepted"] and o["A3_old_freeze_replayed_after_unfreeze_accepted"]
            and o["A3_old_contract_update_replayed_accepted"],
        "ORIGINAL A5: shares after the operator undoes revocation or turns the clock back, other record applies":
            o["A5_shares_after_revocation_undone_in_broker"] == 2 and o["A5_shares_after_broker_clock_turned_back"] == 2
            and o["A5b_amount_shares_with_another_record_in_the_broker"] == 2,
        "ORIGINAL A6: other invoice's value from a swapped pack, from a readable manifest beside, and after a downgrade":
            o["A6_swapped_pack_read_as_other_invoice"] and o["A6_readable_manifest_beside_sealed_gave_other_invoice"]
            and o["A6c_downgrade_without_require_sealed_gave_other_invoice"],
        "ORIGINAL A6b: other store's content from a swapped folder": o["A6b_swapped_store_read_as_other_store"],
        "ORIGINAL A8: task with control characters accepted and shown raw":
            o["A8_task_with_control_characters_accepted"] and o["A8_display_contains_raw_control_characters"],
        "REPAIRED A1: 0 shares to the unapproved key, also through the approval roles":
            r["A1_shares_opened_by_unapproved_key"] == 0 and r["A1_approval_roles_shares_released_to_unapproved_key"] == 0,
        "REPAIRED A1b: 2 shares to the right key, refusal in the audit":
            r["A1b_shares_to_the_right_key_after_a_refused_attempt"] == 2 and r["A1b_refusal_in_audit"],
        "REPAIRED A2: 1 released, A2b: second prepare refused":
            r["A2_units_released_with_one_unit_of_budget_left"] == 1 and r["A2b_prepares_accepted_with_one_nonce"] == 1,
        "REPAIRED A3: replays refused": not (r["A3_old_unfreeze_replayed_accepted"] or r["A3_old_freeze_replayed_after_unfreeze_accepted"]
                                            or r["A3_old_contract_update_replayed_accepted"]),
        "REPAIRED A3b and A3c accepted, A3d refused": r["A3b_unfreeze_after_one_sided_freeze_accepted_by_both"]
            and r["A3c_joint_unfreeze_after_high_freeze_accepted"] and not r["A3d_old_freeze_arriving_late_accepted"],
        "REPAIRED A5, A5b, A5c: 0 shares": r["A5_shares_after_revocation_undone_in_broker"] == 0
            and r["A5_shares_after_broker_clock_turned_back"] == 0 and r["A5b_amount_shares_with_another_record_in_the_broker"] == 0
            and r["A5c_shares_after_revocation_before_first_use"] == 0,
        "REPAIRED A6: swapped pack and readable manifest beside refused": r["A6_swapped_pack_refused"]
            and not r["A6_readable_manifest_beside_sealed_gave_other_invoice"],
        "REPAIRED A6b: swapped store refused": r["A6b_swapped_store_refused"],
        "REPAIRED A6c: downgrade accepted without require-sealed (limit), refused with it":
            r["A6c_downgrade_without_require_sealed_gave_other_invoice"] and not r["A6c_downgrade_with_require_sealed_gave_other_invoice"],
        "REPAIRED A8: task with control characters refused at issue":
            not r["A8_task_with_control_characters_accepted"]
            and not r["A8_render_of_a_record_built_outside_issue_has_raw_control_characters"],
        "Regression: every expectation of E15, E34 (both algorithms), E39, E40 and E41 met again":
            all(reg[k].get("expectations_met") == reg[k].get("expectations_total") for k in REGISTERED
                if reg[k].get("expectations_total") is not None)
            and all(reg[k].get("equal_to_registered") for k in ("E15",)),
        "Regression: the test suite passes": reg["test_suite"]["returncode"] == 0,
    }


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", type=Path, required=True)
    a = ap.parse_args(argv)
    started = dt.datetime.now(dt.timezone.utc)
    run_id = started.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    state = dict(git_commit=git("rev-parse", "HEAD").strip(), git_dirty=bool(git("status", "--porcelain").strip()))
    with tempfile.TemporaryDirectory(prefix="repairs-") as temp:
        work = Path(temp)
        original = work / "original"
        unpack_original(original)
        o = python_probes(original, work / "py-original")
        r = python_probes(ROOT, work / "py-repaired")
        o.update(datalense_probes(original, False, work / "dl-original"))
        r.update(datalense_probes(ROOT, True, work / "dl-repaired"))
        reg = regression(work / "regression")
    checks = expectations(o, r, reg)
    dotnet = subprocess.run(["dotnet", "--version"], capture_output=True, text=True).stdout.strip()
    import cryptography
    from importlib.metadata import version
    result = {
        "run_id": run_id, "started_utc": started.isoformat(), "completed_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "environment": {"platform": platform.platform(), "python": platform.python_version(), "dotnet_sdk": dotnet,
                        "cryptography": cryptography.__version__, "fido2": version("fido2")},
        **state, "original_commit": ORIGINAL_COMMIT, "protocol": "docs/REVIEW_REPAIRS_PROTOCOL.md",
        "deviations": [
            "Two tests in tests/test_approval_binding.py were changed after the protocol, to the behaviour the A5 repair "
            "intends: in the B2 case where the broker's store is changed after intake, the roles keep their own approval, "
            "so the approved status is released and the smuggled-in amount refused. The registered E34 expectation for "
            "that case (0 shares for the whole case) is therefore not met in the regression; that is reported, not hidden.",
            "With VSEC_DATALENSE_REQUIRE_SEALED=1 the repaired reader also refuses a manifest without a pack id, which is "
            "stricter than the protocol states.",
        ],
        "source_sha256": {p.relative_to(ROOT).as_posix(): sha(p.read_bytes()) for p in
                          [HERE / "probes.py", Path(__file__), ROOT / "experiments/vlm_gate/cosign.py",
                           ROOT / "experiments/approval_binding/run.py", ROOT / "experiments/approval_binding/hardware.py",
                           *sorted((ROOT / "vsec-core-fixes/datalense-pack-binding").glob("*"))]},
        "original": o, "repaired": r, "regression": reg,
        "expectations_from_the_protocol": checks, "expectations_met": sum(checks.values()), "expectations_total": len(checks),
    }
    out = a.out / run_id
    out.mkdir(parents=True)
    (out / "stdout.json").write_text(json.dumps(result, indent=2, default=str) + "\n")
    print(json.dumps({"run_id": run_id, "expectations": checks}, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
