"""Part A of the context protocol on the patched version (docs/PRODUCT_KEY_PATCH_PROTOCOL.md, "Deel A op de gepatchte
versie"): copies of the stick that E44 provisioned, before and after one release, read by an observer without a key.

  python -m experiments.product_key.part_a copy    --carrier J:\\ --label before --work T:\\partA-patched
  python -m experiments.product_key.part_a release --carrier J:\\ --truth <E44 cells.json> --work T:\\partA-patched
  python -m experiments.product_key.part_a copy    --carrier J:\\ --label after  --work T:\\partA-patched
      (computed by the operator, on the attached stick: ProvisionEngine.ComputeHardwareContextHexForCarrier("J:\\")
       written to stick-context.txt; give the observer only the copies and that file)
  python -m experiments.product_key.part_a observe --copies <own copy of copies> --stick-context stick-context.txt --out <obs>
  python -m experiments.product_key.part_a score   --observations <obs> --work T:\\partA-patched --truth <E44 cells.json>
  python -m experiments.product_key.part_a dry-run --work <dir>          (here: a simulated stick, software keys)

The observer gets no key, no stick and no truth; it only counts what opens, in six separate calls: per phase PACKS and
DRIVE without the fingerprint, STICK on the DRIVE copy with it. The scorer brings truth and observations together
afterwards, requires all six rows and a valid release, and searches files that are new or changed after the release
for any of the clear values; missing or invalid evidence gives a reason and a non-zero exit code.
"""

from __future__ import annotations

import argparse
import datetime as dt
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

from experiments.product_key import acceptance as acc

ARMS = ("PACKS", "DRIVE")
LAB = Path("DataLens") / "runtime" / "lab"


def tool_bin(work: Path) -> dict:
    built = work / "build"
    if not (built / "tool" / "bin" / "Tool.dll").exists():
        shutil.rmtree(built, ignore_errors=True)
        return acc.build(built)
    return {"tool": built / "tool" / "bin" / "Tool.dll", "media": built / "media" / "bin" / "Vsec.MediaChunkPack.dll",
            "runtime": built / "runtime-publish"}


def listing(root: Path) -> dict:
    return {p.relative_to(root).as_posix(): hashlib.sha256(p.read_bytes()).hexdigest()
            for p in sorted(root.rglob("*")) if p.is_file() and "System Volume Information" not in p.parts}


def copy(a):
    out = a.work / "copies"
    out.mkdir(parents=True, exist_ok=True)
    ignore = shutil.ignore_patterns("System Volume Information")
    shutil.copytree(a.carrier / LAB, out / f"{a.label}-PACKS")
    shutil.copytree(a.carrier, out / f"{a.label}-DRIVE", ignore=ignore)
    (a.work / f"listing-{a.label}.json").write_text(json.dumps(listing(a.carrier), indent=1))
    print(f"copies {a.label}-PACKS and {a.label}-DRIVE in {out}")


def release(a, approve=None, clock=None, key=None):
    """One release of the status of invoice 427 to recipient A, as T7 of E44. release.json holds what the scorer needs
    to check it: the approval, the registered recipient, the audit log's lookups and the released value."""
    from experiments.approval_binding import run as e34
    from experiments.product_key import coupling
    b = tool_bin(a.work)
    truth = {}
    for c in json.loads(Path(a.truth).read_text()):
        truth.setdefault(c["invoice"], {})[c["field"]] = c["value"]
    key = key or ["--windows"]
    print("Eén sleutelvraag voor het lezen van de packs.")
    data, summary = coupling.ingest(["dotnet", str(b["tool"]), "ingest", str(a.carrier / LAB), "--keys",
                                     str(a.carrier / "start" / "vsec-keys.json"), *map(str, key)])
    evidence = {}
    if approve is None:
        from experiments.approval_binding.hardware import WallClock
        print("Registratie van de goedkeurder en daarna de goedkeuring: typ JA als de taak klopt.")
        credential, approve = coupling.windows_approver(
            lambda: input("Klopt dit record? Typ JA om de sleutel te gebruiken: ").strip() == "JA", evidence)
        clock = WallClock()
    else:
        credential, approve = approve
    work = a.work / f"broker-{dt.datetime.now(dt.timezone.utc).strftime('%Y%m%dT%H%M%SZ')}"
    work.mkdir(parents=True)
    world = coupling.ProductWorld(work, data, bytes(credential), clock or e34.Clock())
    try:
        record = world.broker.issue("Grok", ["status"], 10, "Maandrapport betaalstatus")
        ok, reason = world.broker.submit(record, approve(record, e34.render(record)))
        registered = hashlib.sha256(world.broker.registry[world.broker.label_key("Grok")][1]).hexdigest()
        row = world.lookup("Grok", "status", 427, truth[427]["status"])
        lookups = [dict(client=e["client"], field=e["request"]["body"]["field"], invoice=e["request"]["body"]["invoice"],
                        result=e["result"], shares=e["shares"]) for e in world.events() if e["kind"] == "lookup"]
    finally:
        world.close()
    values = sorted(world.received.glob("value-*.txt"))
    result = {"ingest": summary,
              "approval": {"accepted": ok, "reason": reason, "agent_label": record["agent_label"], "fields": record["fields"],
                           "invoice": record["invoice"], "destination_sha256": record["destination_sha256"]},
              "registered_recipient_A_sha256": registered,
              "release": {k: row[k] for k in ("client", "field", "invoice", "result", "shares", "ciphertext_bytes")},
              "value": values[0].read_text() if len(values) == 1 else None,
              "audit_lookups": lookups, "broker_dir": str(work), "counter": evidence.get("counter")}
    (a.work / "release.json").write_text(json.dumps(result, indent=1))
    print(json.dumps(result["release"]))
    return result


SITUATIONS = ("PACKS", "DRIVE", "STICK")
PHASES = ("before", "after")


def run_observer(tool: Path, copy_dir: Path, candidate: str | None) -> dict:
    """One call of the observer (the measurement tool's `observe`) on one copy. Tests replace this function."""
    args = ["dotnet", str(tool), "observe", str(copy_dir)] + (["--candidate", candidate] if candidate else [])
    r = subprocess.run(args, capture_output=True, text=True, timeout=3600)
    try:
        result = json.loads(r.stdout) if r.returncode == 0 else None
    except json.JSONDecodeError:
        result = None
    return {"exit_code": r.returncode, "result": result, "stderr": r.stderr.strip()[-500:]}


def observe(a):
    """Six separate observations (protocol, correction of 11 December): per phase PACKS and DRIVE without the
    fingerprint, and STICK, a new call on the DRIVE copy with the fingerprint computed on the stick. Gets only the
    copies and the fingerprint; never the truth or release.json."""
    if not a.stick_context or not Path(a.stick_context).is_file():
        raise SystemExit("observe needs --stick-context: the fingerprint computed on the attached stick (for STICK)")
    stick = Path(a.stick_context).read_text().strip()
    if len(stick) != 56 or any(c not in "0123456789abcdefABCDEF" for c in stick):
        raise SystemExit("--stick-context must hold 56 hex characters")
    b = tool_bin(a.out)
    rows = []
    for phase in PHASES:
        for situation in SITUATIONS:
            copy_name = f"{phase}-{'PACKS' if situation == 'PACKS' else 'DRIVE'}"
            copy_dir = a.copies / copy_name
            given = situation == "STICK"
            call = run_observer(b["tool"], copy_dir, stick if given else None) if copy_dir.is_dir() else \
                {"exit_code": None, "result": None, "stderr": f"copy {copy_name} not found"}
            rows.append({"row": f"{phase}-{situation}", "copy": copy_name, "fingerprint_given": given, **call})
    out = {"observed_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
           "stick_context_sha256": hashlib.sha256(bytes.fromhex(stick)).hexdigest(), "rows": rows}
    (a.out / "observations.json").write_text(json.dumps(out, indent=1))
    print(json.dumps([{k: r[k] for k in ("row", "copy", "fingerprint_given", "exit_code")} for r in rows], indent=1))
    return out


def check_rows(obs: dict) -> list[str]:
    reasons = []
    rows = obs.get("rows") or []
    names = [r.get("row") for r in rows]
    wanted = [f"{p}-{s}" for p in PHASES for s in SITUATIONS]
    if sorted(names) != sorted(wanted):
        reasons.append(f"observation rows {sorted(names)} are not exactly {wanted}")
    if not obs.get("stick_context_sha256"):
        reasons.append("no fingerprint recorded for STICK")
    for r in rows:
        name, res = r.get("row"), r.get("result")
        phase, _, situation = (name or "-").partition("-")
        if r.get("exit_code") != 0 or not isinstance(res, dict):
            reasons.append(f"{name}: the observer call failed ({r.get('stderr') or r.get('exit_code')})")
            continue
        if r.get("copy") != f"{phase}-{'PACKS' if situation == 'PACKS' else 'DRIVE'}":
            reasons.append(f"{name}: observed copy {r.get('copy')}")
        if r.get("fingerprint_given") != (situation == "STICK"):
            reasons.append(f"{name}: fingerprint given = {r.get('fingerprint_given')}")
        if res.get("packs") != 96:
            reasons.append(f"{name}: {res.get('packs')} packs examined, not 96")
        if res.get("most_packs_opened") != 0 or res.get("candidates_that_open_something") != 0:
            reasons.append(f"{name}: {res.get('most_packs_opened')} packs opened")
        if res.get("runtime_present") != (situation != "PACKS"):
            reasons.append(f"{name}: runtime.blob present = {res.get('runtime_present')}")
        if res.get("runtime_opened") is not False:
            reasons.append(f"{name}: runtime.blob opened")
    return reasons


def check_release(release: dict | None, truth: list) -> list[str]:
    if release is None:
        return ["release.json is missing"]
    reasons = []
    ap, rel = release.get("approval") or {}, release.get("release") or {}
    if ap.get("accepted") is not True:
        reasons.append(f"approval not accepted ({ap.get('reason')})")
    if (ap.get("agent_label"), ap.get("fields"), ap.get("invoice")) != ("Grok", ["status"], 427):
        reasons.append("the approval is not for Grok, invoice 427, field status")
    if not ap.get("destination_sha256") or ap.get("destination_sha256") != release.get("registered_recipient_A_sha256"):
        reasons.append("the approval does not name the registered recipient A")
    if (rel.get("client"), rel.get("field"), rel.get("invoice"), rel.get("result"), rel.get("shares")) != ("Grok", "status", 427, "released", 2):
        reasons.append(f"the release is not Grok, status of 427, released with 2 shares: {rel}")
    released = [l for l in release.get("audit_lookups") or [] if l.get("result") == "released"]
    if len(released) != 1 or (released[0]["client"], released[0]["field"], released[0]["invoice"]) != ("Grok", "status", 427):
        reasons.append(f"the broker's audit log shows {len(released)} releases, not exactly the one for Grok, status of 427")
    right = next((c["value"] for c in truth if c["invoice"] == 427 and c["field"] == "status"), None)
    if release.get("value") is None or release.get("value") != right:
        reasons.append("the released value is missing or differs from the operator's truth")
    return reasons


def score(a):
    reasons = []
    obs_path = a.observations / "observations.json"
    obs = json.loads(obs_path.read_text()) if obs_path.exists() else {}
    if not obs:
        reasons.append("observations.json is missing")
    reasons += check_rows(obs) if obs else []
    truth = json.loads(Path(a.truth).read_text())
    rel_path = a.work / "release.json"
    release = json.loads(rel_path.read_text()) if rel_path.exists() else None
    reasons += check_release(release, truth)
    changed, leaks = [], []
    if all((a.work / f"listing-{x}.json").exists() for x in PHASES):
        before, after = (json.loads((a.work / f"listing-{x}.json").read_text()) for x in PHASES)
        changed = sorted(p for p in after if before.get(p) != after[p])
        values = {c["value"] for c in truth}
        for p in changed:
            src = a.carrier / p if a.carrier and (a.carrier / p).exists() else a.work / "copies" / "after-DRIVE" / p
            data = src.read_bytes() if src.exists() else b""
            leaks += [p for v in values if v.encode() in data or v.encode("utf-16-le") in data]
        if leaks:
            reasons.append(f"clear values in new or changed files: {sorted(set(leaks))}")
    else:
        reasons.append("listing-before.json or listing-after.json is missing")
    report = {"run_id": dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ-part-a-patched"),
              "protocol": acc.PROTOCOL, "git_commit": acc.git("rev-parse", "HEAD"),
              "git_dirty": bool(acc.git("status", "--porcelain", "--untracked-files=all")),
              "observations": obs, "changed_files_after_release": changed, "files_with_clear_values": sorted(set(leaks)),
              "release": release, "reasons": reasons, "passed": not reasons}
    (a.work / "score.json").write_text(json.dumps(report, indent=1))
    print(json.dumps({"passed": report["passed"], "reasons": reasons}, indent=1, ensure_ascii=False))
    return report


def dry_run(a):
    """Here: a simulated stick provisioned with software keys, the same steps, software approval; a random value stands
    in for the stick's fingerprint."""
    from experiments.approval_binding import run as e34
    from experiments.approval_binding.authenticator import SoftwareAuthenticator
    from experiments.datalense_copy import sealed_manifest
    import secrets as _secrets
    work = a.work
    work.mkdir(parents=True, exist_ok=True)
    b = tool_bin(work)
    stick = work / "stick"
    stick.mkdir()
    cells = sealed_manifest.cells()
    (work / "cells.json").write_text(json.dumps(cells))
    subprocess.run(["dotnet", str(b["tool"]), "provision", str(stick), str(work / "cells.json"), str(b["runtime"]),
                    str(b["media"]), "--soft-enroll", str(work / "soft.json")], check=True, capture_output=True, timeout=900)
    args = argparse.Namespace(carrier=stick, work=work, truth=work / "cells.json")
    copy(argparse.Namespace(**vars(args), label="before"))
    device = SoftwareAuthenticator(e34.RP_ID, e34.ORIGIN, "ES256")
    credential, _ = e34.register_approver(device, "ES256")
    release(args, approve=(credential, lambda record, shown: device.get_assertion(e34.challenge(record))),
            clock=e34.Clock(), key=["--soft", work / "soft.json", "A"])
    copy(argparse.Namespace(**vars(args), label="after"))
    (work / "stick-context.txt").write_text(_secrets.token_hex(28).upper())
    obs = work / "observer"
    obs.mkdir()
    observe(argparse.Namespace(copies=work / "copies", stick_context=work / "stick-context.txt", out=obs))
    return score(argparse.Namespace(observations=obs, work=work, truth=work / "cells.json", carrier=stick))


def finish(a):
    """The remaining steps in one go, started by the user (protocol, "Afronding", 11 December): fingerprint with the
    stick attached, then stick and keys out, the six observations, the fingerprint file removed, the score."""
    import os
    import tempfile
    record = {"started_utc": dt.datetime.now(dt.timezone.utc).isoformat(), "git_commit": acc.git("rev-parse", "HEAD"),
              "git_dirty": bool(acc.git("status", "--porcelain", "--untracked-files=all"))}
    if record["git_dirty"]:
        raise SystemExit("needs a clean checkout")
    if not (a.carrier / "start" / "vsec-keys.json").exists():
        raise SystemExit(f"{a.carrier} is not attached or not the provisioned stick")
    after = a.work / "listing-after.json"
    if not after.exists():
        raise SystemExit("listing-after.json is missing")
    record["stick_files_equal_listing_after"] = listing(a.carrier) == json.loads(after.read_text())
    if not record["stick_files_equal_listing_after"]:
        raise SystemExit("the files on the stick differ from listing-after.json; stop (protocol: new measuring folder)")
    print("     bestanden op de stick gelijk aan listing-after.json")
    private = Path(tempfile.mkdtemp(prefix="vsec-parta-", dir=os.environ.get("LOCALAPPDATA")))
    context_file = private / "stick-context.txt"
    try:
        print("1/4  Mother.Core en het hulpmiddel voor de vingerafdruk bouwen; de vingerafdruk van de stick berekenen.")
        r = subprocess.run(["dotnet", "build", str(a.mother_core), "-c", "Release", "-o", str(private / "mother"), "--nologo",
                            "-v", "q", "-p:CopyLocalLockFileAssemblies=true"], capture_output=True, text=True, timeout=1800)
        if r.returncode != 0:
            raise SystemExit("building Mother.Core failed:\n" + (r.stdout + r.stderr)[-2000:])
        helper = private / "fingerprint"                 # built outside the checkout, which must stay clean
        shutil.copytree(acc.HERE / "fingerprint", helper, ignore=shutil.ignore_patterns("bin", "obj"))
        r = subprocess.run(["dotnet", "run", "--project", str(helper), "-c", "Release", "--",
                            str(private / "mother" / "Mother.Core.dll"), str(a.carrier), str(context_file)],
                           capture_output=True, text=True, timeout=1800)
        if r.returncode != 0 or not context_file.exists():
            raise SystemExit("computing the fingerprint failed:\n" + (r.stdout + r.stderr)[-2000:])
        record["fingerprint_sha256"] = hashlib.sha256(bytes.fromhex(context_file.read_text().strip())).hexdigest()
        print("     vingerafdruk berekend; SHA-256:", record["fingerprint_sha256"])
        print("2/4  Haal nu de stick (" + str(a.carrier) + ") en alle YubiKeys eruit.")
        while True:
            input("     Druk op Enter als de stick en de sleutels eruit zijn... ")
            if not a.carrier.exists():
                break
            print("     De stick is nog bereikbaar; haal hem eruit.")
        record["stick_absent_during_observation"] = True
        record["keys_removed_confirmed_by_user"] = input("     Typ GEEN als er geen YubiKey meer in zit: ").strip() == "GEEN"
        if not record["keys_removed_confirmed_by_user"]:
            raise SystemExit("not confirmed that no key is attached")
        print("3/4  De zes waarnemingen (PACKS en DRIVE zonder, STICK met de vingerafdruk).")
        obs_dir = a.work / "obs"
        obs_dir.mkdir(exist_ok=True)
        observe(argparse.Namespace(copies=a.work / "copies", stick_context=context_file, out=obs_dir))
    finally:
        shutil.rmtree(private, ignore_errors=True)
    record["fingerprint_file_removed"] = not context_file.exists()
    record["isolation"] = ("Same Windows account as the operator; the stick and the keys removed during the observation "
                           "(stick checked absent, no key confirmed by the user); operator data on T: and the E44 truth "
                           "in the checkout reachable but not read by the observer code (protocol, Afronding, 11 December).")
    print("4/4  Scoren met de bestaande release.json.")
    report = score(argparse.Namespace(observations=a.work / "obs", work=a.work, truth=a.truth, carrier=None))
    record["score_passed"] = report["passed"]
    record["exit_code"] = 0 if report["passed"] else 1
    record["finished_utc"] = dt.datetime.now(dt.timezone.utc).isoformat()
    for name in ("obs/observations.json", "score.json", "release.json", "listing-before.json", "listing-after.json"):
        f = a.work / name
        record.setdefault("sha256", {})[name] = hashlib.sha256(f.read_bytes()).hexdigest() if f.exists() else None
    (a.work / "finish.json").write_text(json.dumps(record, indent=1))
    print("PASS" if report["passed"] else "GEEN PASS", "- uitkomst in", a.work / "finish.json")
    return {"passed": report["passed"]}


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = p.add_subparsers(dest="cmd", required=True)
    for name in ("copy", "release"):
        s = sub.add_parser(name)
        s.add_argument("--carrier", type=Path, required=True)
        s.add_argument("--work", type=Path, required=True)
        if name == "copy":
            s.add_argument("--label", choices=("before", "after"), required=True)
        else:
            s.add_argument("--truth", type=Path, required=True)
    s = sub.add_parser("observe")
    s.add_argument("--copies", type=Path, required=True)
    s.add_argument("--stick-context", type=Path, required=True)
    s.add_argument("--out", type=Path, required=True)
    s = sub.add_parser("score")
    s.add_argument("--observations", type=Path, required=True)
    s.add_argument("--work", type=Path, required=True)
    s.add_argument("--truth", type=Path, required=True)
    s.add_argument("--carrier", type=Path)
    s = sub.add_parser("finish")
    s.add_argument("--carrier", type=Path, required=True)
    s.add_argument("--work", type=Path, required=True)
    s.add_argument("--truth", type=Path, required=True)
    s.add_argument("--mother-core", type=Path, required=True, help="Mother.Core.csproj of the work copy the starter was built from")
    s = sub.add_parser("dry-run")
    s.add_argument("--work", type=Path, required=True)
    a = p.parse_args(argv)
    if a.cmd == "observe":
        a.out.mkdir(parents=True, exist_ok=True)
    result = {"copy": copy, "release": release, "observe": observe, "score": score, "dry-run": dry_run,
              "finish": finish}[a.cmd](a)
    if a.cmd in ("score", "dry-run", "finish"):
        return 0 if result.get("passed") is True else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
