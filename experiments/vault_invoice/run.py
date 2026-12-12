"""Isolated Windows Vault folder demo with per-unit E45 releases."""
import argparse
import base64
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import platform
import secrets
import shutil
import subprocess
import sys
import uuid

from fido2.server import Fido2Server
from fido2.utils import websafe_encode
from fido2.webauthn import AuthenticationResponse, AttestedCredentialData, PublicKeyCredentialRpEntity, UserVerificationRequirement
from experiments.product_key import unit_hardware_a as hw
from experiments.vault_invoice import build

PROTOCOL = "docs/VAULT_INVOICE_DROP_PROTOCOL.md"
FIELDS = ("status", "amount", "iban")


def prepare(run, soft):
    source, drop = run / "operator", run / "sleepmap"
    for folder in [source, drop, run / "scratch"]:
        folder.mkdir()
    cells, hashes = [], {}
    for invoice in range(427, 459):
        row = {"invoice": invoice}
        for field in FIELDS:
            row[field] = field.upper() + "-" + secrets.token_hex(16).upper()
            cells.append({"invoice": invoice, "field": field, "value": row[field]})
        name = f"factuur-{invoice}.json"
        hw.save(source / name, row)
        hashes[name] = build.digest(source / name)
        if invoice != 427 or soft:
            shutil.copyfile(source / name, drop / name)
    # A separate reference also survives a normal Windows move of the operator's example.
    hw.save(source / "expected.json", cells)
    return cells, hashes


def forms(value):
    raw = value.encode("ascii")
    return [raw, value.encode("utf-16-le"), raw.hex().encode(), raw.hex().upper().encode(), base64.b64encode(raw)]


def scan(roots, values):
    needles = [(value, variant) for value in values for variant in forms(value)]
    files = 0
    hits = set()
    for root in roots:
        for path in root.rglob("*"):
            if path.is_file():
                files += 1
                data = path.read_bytes()
                hits.update((path, value) for value, variant in needles if variant in data)
    return files, hits


def verify_task(report):
    record = report["approval_record"]
    credential = AttestedCredentialData(bytes.fromhex(report["credential_public"]))
    assertion = AuthenticationResponse.from_dict(report["assertion_public"])
    server = Fido2Server(PublicKeyCredentialRpEntity(id=hw.e34.RP_ID, name="VSEC"),
                         verify_origin=lambda origin: origin == hw.e34.ORIGIN)

    def verify(candidate):
        state = {"challenge": websafe_encode(hw.e34.challenge(candidate)),
                 "user_verification": UserVerificationRequirement.REQUIRED}
        server.authenticate_complete(state, [credential], assertion)
    verify(record)
    for change in [{"fields": ["amount"]}, {"invoice": 428}, {"destination_sha256": report["recipient_B_sha256"]}]:
        try:
            verify({**record, **change})
        except ValueError:
            continue
        raise ValueError("De assertion werd aanvaard voor een gewijzigde taak.")


def exercise(root, args, report):
    soft = args.software_preflight
    report["phase"] = "build"
    print("Vault en de E45-reader en -writer worden gebouwd.", flush=True)
    assembly, report["vault_build"] = build.build(args.consumer_ui, root / "build/vault-ui")
    tools = hw.acc.build(root / "build/e45")
    report["media_writer_sha256"] = build.digest(tools["media"])
    report["reader_sha256"] = build.digest(tools["tool"])
    cells, hashes = prepare(root, soft)
    role_a, role_b = secrets.token_bytes(32), secrets.token_bytes(32)
    contexts = {}
    for row in cells:
        name = hw.unit.gate.unit_name(hw.unit.vsec_broker.FIELDS[row["field"]], row["invoice"])
        contexts[name] = hw.unit.unit_context(role_a, role_b, name).hex()
    report["phase"] = "vault_sync"
    command = ["dotnet", str(assembly), str(root), str(tools["media"])]
    if soft:
        command.append("--software-click")
    print("Open de voorbeeldfactuur en de kluismap in het Vault-venster. Sleep 427 naar de kluismap en kies Sync.", flush=True)
    with subprocess.Popen(command, stdin=subprocess.PIPE, text=True, env={**os.environ, "TEMP": str(root/"scratch"),
                          "TMP": str(root/"scratch")}) as ui:
        ui.communicate(json.dumps({"Hashes": hashes, "Contexts": contexts}) + "\n")
        if ui.returncode:
            raise RuntimeError(f"Vault Sync niet voltooid (exit {ui.returncode}).")
    contexts.clear()
    receipt = json.loads((root / "import.json").read_bytes())
    folder = root / "vault"
    index = receipt["index"]
    if receipt["hashes"] != hashes or receipt["files"] != 32 or any((root / "sleepmap").iterdir()):
        raise ValueError("Bronbinding, telling of lege sleepmap klopt niet.")
    report["phase"] = "positive_controls"
    hw.check_packs(folder, tools, cells, role_a, role_b, index)
    values = [c["value"] for c in cells]
    control = root / "operator" / "scancontrole"
    control.mkdir()
    for n, data in enumerate(forms(values[0])):
        (control / str(n)).write_bytes(data)
    if len(scan([control], [values[0]])[1]) != 5:
        raise ValueError("Geplante scancontrole niet gevonden.")
    scanned, hits = scan([folder, root / "sleepmap", root / "scratch"], values)
    report["storage_scan"] = {"files": scanned, "canaries": len(set(values)), "hits": len(hits), "control_forms": 5}
    if hits or len(set(values)) != 96:
        raise ValueError("Leesbare testwaarde na Sync of hergebruikte testwaarde.")
    print("Sync bevestigd: 32 bronbestanden, 96 unieke veldwaarden, alle 96 packs correct.", flush=True)
    report["phase"] = "approval"
    hw.exercise_recipient(root, report, soft, cells, role_a, role_b, folder, tools, index)
    verify_task(report)
    withheld = [v for v in values if v != report["U1"]["value"]]
    scanned, hits = scan([root / "broker/received"], withheld)
    report["recipient_scan"] = {"files": scanned, "withheld_values": len(withheld), "hits": len(hits)}
    if hits:
        raise ValueError("Ander veld gevonden in agentmateriaal.")
    report["phase"] = "complete"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--consumer-ui", type=Path, required=True)
    parser.add_argument("--software-preflight", action="store_true")
    args = parser.parse_args()
    base = args.out.resolve()
    if base.is_relative_to(hw.acc.ROOT):
        parser.error("Kies een uitvoermap buiten de checkout.")
    mode = "software-preflight" if args.software_preflight else "windows-key-A"
    run_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:8]
    root = base / mode / run_id
    root.mkdir(parents=True)
    report = {"run_id": run_id, "passed": False, "mode": mode, "protocol": PROTOCOL, "platform": platform.platform()}
    try:
        report.update(commit=hw.acc.git("rev-parse","HEAD"), git_dirty=bool(hw.acc.git("status","--porcelain")))
        if report["git_dirty"]:
            raise ValueError("De werkboom bevat wijzigingen.")
        exercise(root, args, report)
        report["passed"] = True
    except (Exception, KeyboardInterrupt) as exc:
        report["error"] = f"{type(exc).__name__}: {exc}"
        print(report["error"], flush=True)
    hw.save(root / "stdout.json", report)
    artifacts = [root / "stdout.json", root / "import.json", root / "fixture.json", root / "broker/broker-audit.jsonl",
                 root / "operator/expected.json"]
    for path in [root / "operator", root / "vault", root / "broker/received"]:
        artifacts.extend(p for p in path.rglob("*") if p.is_file())
    hw.save(root / "manifest.json", {p.relative_to(root).as_posix(): build.digest(p) for p in artifacts if p.is_file()})
    if report["passed"]:
        print(f"PASS - ontvanger A las {report['U1']['value']}; 1 van 96 packs geopend, vier verzoeken geweigerd.")
    print(root, flush=True)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
