"""Windows hardware approval for the E45 recipient test. See docs/E45_HARDWARE_A.md."""

import argparse
import datetime as dt
import hashlib
import json
import platform
import secrets
import subprocess
import sys
import uuid
from importlib.metadata import version
from pathlib import Path

from experiments.approval_binding.hardware import WallClock
from experiments.product_key import unit_release as unit

acc, e34, wire = unit.acc, unit.e34, unit.wire
PROTOCOL = "docs/E45_HARDWARE_A.md"


def save(path, data):
    path.write_text(json.dumps(data, indent=2, ensure_ascii=False), encoding="utf-8")


def provision_checked(folder, tools, cells, role_a, role_b):
    index = unit.provision(folder, cells, tools["media"], role_a, role_b)
    check_packs(folder, tools, cells, role_a, role_b, index)
    return index


def check_packs(folder, tools, cells, role_a, role_b, index):
    manifests = {p.parent.name for p in folder.glob("*/vsecmedia-manifest.blob")}
    if len(cells) != 96 or len(manifests) != 96 or manifests != set(index.values()):
        raise ValueError("De map bevat geen 96 afzonderlijke verzegelde packs.")
    for cell in cells:
        name = unit.gate.unit_name(unit.vsec_broker.FIELDS[cell["field"]], cell["invoice"])
        ctx = unit.unit_context(role_a, role_b, name)
        read = subprocess.run(["dotnet", str(tools["tool"]), "read-pack", str(folder / index[name])],
                              input=ctx.hex() + "\n", text=True, capture_output=True, check=True, timeout=60)
        rows = json.loads(read.stdout)
        expected = {key: str(value) for key, value in cell.items()}
        if len(rows) != 1 or any(str(rows[0].get(k)) != v for k, v in expected.items()):
            raise ValueError(f"Positieve controle faalt bij {name}.")


def checked_lookup(world, field, invoice):
    row = world.lookup("Grok", field, invoice)
    reply = json.loads((world.received / f"response-{world.count:02d}.bin").read_bytes())
    body = reply["body"]
    pub = wire.Ed25519PublicKey.from_public_bytes(bytes.fromhex(world.cfg["Grok"]["server_key"]))
    pub.verify(bytes.fromhex(reply["signature"]), wire.canonical(body))
    signed_event = json.loads(world.audit.read_bytes().splitlines()[-1])
    event = signed_event["event"]
    pub.verify(bytes.fromhex(signed_event["signature"]), wire.canonical(event))
    request = event["request"]
    if (body["request_hash"] != hashlib.sha256(wire.canonical(request)).hexdigest()
            or request["body"]["invoice"] != invoice or request["body"]["field"] != field
            or body["result"] != row["result"]):
        raise ValueError("Brokerantwoord en auditregel komen niet overeen.")
    return row, body


def run(out, report, soft):
    cells = unit.sealed_manifest.cells()
    role_a, role_b = secrets.token_bytes(32), secrets.token_bytes(32)
    folder = out / "packs"
    print("Bouwen en 96 synthetische packs schrijven en controleren...", flush=True)
    tools = acc.build(out / "build")
    index = provision_checked(folder, tools, cells, role_a, role_b)
    exercise_recipient(out, report, soft, cells, role_a, role_b, folder, tools, index)


def exercise_recipient(out, report, soft, cells, role_a, role_b, folder, tools, index):
    report["positive_controls"] = len(index)
    target = unit.gate.unit_name(unit.vsec_broker.FIELDS["status"], 427)
    report["target_pack"] = index[target]
    save(out / "fixture.json", {"cells": cells, "pack_index": index})
    print("Positieve controle: 96/96 packs leesbaar met hun eigen context.", flush=True)
    evidence = {}
    report["webauthn"] = evidence
    if soft:
        device = unit.SoftwareAuthenticator(e34.RP_ID, e34.ORIGIN, "ES256")
        cred, _ = e34.register_approver(device, "ES256")
        def approve(record, shown):
            return device.get_assertion(e34.challenge(record))
    else:
        input("Steek alleen externe YubiKey A in. Druk op Enter voor registratie. ")
        cred, approve = unit.coupling.windows_approver(
            lambda: input("Klopt de taak en de ontvanger? Typ JA: ").strip() == "JA", evidence)
    report["credential_public"] = bytes(cred).hex()
    broker_dir = out / "broker"
    broker_dir.mkdir()
    world = unit.UnitWorld(broker_dir, cred, WallClock(), role_a, role_b, folder, index, tools["tool"])
    try:
        key = world.broker.label_key("Grok")
        dest_a = hashlib.sha256(world.broker.registry[key][1]).hexdigest()
        report["recipient_A_sha256"] = dest_a
        report["broker_public"] = world.cfg["Grok"]["server_key"]
        record = world.broker.issue("Grok", ["status"], 10, "Maandrapport betaalstatus")
        if record["destination_sha256"] != dest_a or record["fields"] != ["status"] or record["invoice"] != 427:
            raise ValueError("Onverwachte taak.")
        report["approval_record"] = record
        print(f"Verwachte ontvanger A: {dest_a}", flush=True)
        assertion = approve(record, e34.render(record))
        report["assertion_public"] = dict(assertion)
        ok, reason = world.broker.submit(record, assertion)
        if not ok:
            raise ValueError(f"Taakgoedkeuring geweigerd: {reason}")
        row, body = checked_lookup(world, "status", 427)
        expected = next(c["value"] for c in cells if c["invoice"] == 427 and c["field"] == "status")
        report["U1"] = {"shares": row["shares"], "pack_bytes": row["pack_bytes"], "value": row["value"],
                        "correct_status": row["value"] == expected, "received_pack": body.get("pack_id")}
        if (row["result"] != "released" or row["shares"] != 2 or len(body["shares"]) != 2 or body["unit"] != target
                or body["pack_id"] != index[target] or row["value"] != expected or row["pack_bytes"] <= 0):
            raise ValueError("U1: ontbrekende of onjuiste vrijgave voor A.")
        check = subprocess.run(["dotnet", str(tools["tool"]), "count-open", str(folder)],
                               input=row["context"].hex() + "\n", text=True, capture_output=True,
                               check=True, timeout=180)
        opened = json.loads(check.stdout)
        report["U2"] = {"packs_tested": len(index), "opened": opened, "closed": len(index) - len(opened)}
        if opened != [index[target]]:
            raise ValueError("U2: het resultaat is niet precies de goedgekeurde eenheid.")
        report["U4"] = {}
        for label, invoice, field in [("A_amount", 427, "amount"), ("A_iban", 427, "iban"),
                                      ("A_other_invoice", 428, "status"), ("B_status", 427, "status")]:
            if label == "B_status":
                other_dest = wire.public_der(unit.X25519PrivateKey.generate())
                world.broker.registry[key] = ("Grok", other_dest)
                report["recipient_B_sha256"] = hashlib.sha256(other_dest).hexdigest()
            denied, body = checked_lookup(world, field, invoice)
            has_payload = any(k in body for k in ("pack", "pack_id", "shares"))
            report["U4"][label] = {"result": denied["result"], "shares": denied["shares"],
                                   "pack_bytes": denied["pack_bytes"], "payload_present": has_payload}
            if denied["result"] != "denied" or denied["shares"] != 0 or denied["pack_bytes"] != 0 or has_payload:
                raise ValueError(f"U4: {label} kreeg een onterechte vrijgave.")
    finally:
        world.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--out", type=Path, required=True)
    parser.add_argument("--software-preflight", action="store_true")
    args = parser.parse_args()
    base = args.out.resolve()
    if base.is_relative_to(acc.ROOT.resolve()):
        parser.error("Kies een uitvoermap buiten de checkout.")
    mode = "software-preflight" if args.software_preflight else "windows-key-A"
    run_id = dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    out = base / mode / run_id
    out.mkdir(parents=True)
    report = {"run_id": run_id, "mode": mode, "protocol": PROTOCOL, "passed": False}
    try:
        report.update(commit=acc.git("rev-parse", "HEAD"), git_dirty=bool(acc.git("status", "--porcelain")),
                      platform=platform.platform(), python=platform.python_version(), fido2=version("fido2"),
                      cryptography=version("cryptography"))
        if report["git_dirty"]:
            raise ValueError("De proef vereist een schone checkout.")
        run(out, report, args.software_preflight)
        report["passed"] = True
    except (Exception, KeyboardInterrupt) as error:
        report["error"] = f"{type(error).__name__}: {error}"
        print(report["error"], flush=True)
    save(out / "stdout.json", report)
    artifacts = [out / "stdout.json", out / "fixture.json", out / "broker" / "broker-audit.jsonl"]
    artifacts.extend(sorted((out / "broker" / "received").glob("response-*.bin")))
    save(out / "manifest.json", {p.relative_to(out).as_posix(): acc.sha(p) for p in artifacts if p.is_file()})
    if report["passed"]:
        print("PASS - A las de status, 1 van 96 packs open, 95 dicht; vier verzoeken geweigerd.")
    print(f"{mode}: {out}", flush=True)
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
