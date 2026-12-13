"""Part B of docs/DATALENSE_CONTEXT_PROTOCOL.md on Windows: a DataLense context opened only with a registered key.

  python -B -m experiments.datalense_context.hardware --check
  python -B -m experiments.datalense_context.hardware --carrier E:\\ --out <folder outside the checkout>

Needs: Windows with the WebAuthn API, the .NET 8 SDK, python with fido2==2.2.1 and cryptography, two FIDO2 keys
(A and B), an EMPTY test USB stick (the run refuses a non-empty carrier) and a clean checkout. Windows asks for each
key in turn: registration of A, registration of B, the PRF of A and of B for provisioning, opening with A, opening
with B, and one prompt that the operator cancels on purpose (B7).
"""

from __future__ import annotations

import argparse
import json
import platform
import secrets
import shutil
import subprocess
import sys
import tempfile
import uuid
from collections.abc import Mapping
from dataclasses import replace
from datetime import datetime, timezone
from hashlib import sha256
from importlib.metadata import version
from pathlib import Path

from fido2.server import Fido2Server
from fido2.utils import websafe_decode
from fido2.webauthn import (AuthenticatorAttachment, PublicKeyCredentialParameters, PublicKeyCredentialRpEntity,
                            PublicKeyCredentialType, PublicKeyCredentialUserEntity, ResidentKeyRequirement,
                            UserVerificationRequirement)

from experiments.approval_binding import hardware as e34hw
from experiments.datalense_context import observer, wrap
from experiments.datalense_context.software import SoftwarePrfKey

ROOT = Path(__file__).resolve().parents[2]
PROTOCOL = "docs/DATALENSE_CONTEXT_PROTOCOL.md"
RP_ID, ORIGIN = "approve.vsec.test", "https://approve.vsec.test"
UV = UserVerificationRequirement.REQUIRED
FIX = ROOT / "vsec-core-fixes/datalense-pack-binding"


def prf_output(response):
    """(enabled, first) from a response's client extension results, whichever form python-fido2 gives."""
    ext = response.client_extension_results
    prf = ext.get("prf") if hasattr(ext, "get") else None
    if prf is None:
        return None, None
    enabled = prf.get("enabled") if isinstance(prf, Mapping) else getattr(prf, "enabled", None)
    results = prf.get("results") if isinstance(prf, Mapping) else getattr(prf, "results", None)
    first = None
    if results is not None:
        first = results.get("first") if isinstance(results, Mapping) else getattr(results, "first", None)
        if isinstance(first, str):
            first = websafe_decode(first)
    return enabled, first


class Key:
    """One registered hardware key: credential and a PRF function that asks Windows for the key."""

    def __init__(self, label, client, server, report):
        self.label, self.client, self.server, self.report = label, client, server, report
        self.credential = None

    def enroll(self):
        options, state = self.server.register_begin(
            PublicKeyCredentialUserEntity(id=uuid.uuid4().bytes, name=f"VSEC-context-{self.label}"),
            resident_key_requirement=ResidentKeyRequirement.DISCOURAGED, user_verification=UV,
            authenticator_attachment=AuthenticatorAttachment.CROSS_PLATFORM)
        # WebAuthn asks for prf at registration with an empty object, but python-fido2 2.2.1 treats an empty prf input
        # as absent and then does not ask the key for hmac-secret (first run 20261210T210616Z-bbecc46f). With an eval
        # salt the input counts; the salt itself is not used later.
        creation = replace(options.public_key, hints=e34hw.HINT,
                           extensions={"prf": {"eval": {"first": secrets.token_bytes(32)}}})
        response = self.client.make_credential(creation)
        auth_data = self.server.register_complete(state, response)
        enabled, _ = prf_output(response)
        self.credential = auth_data.credential_data
        self.report["keys"][self.label] = {
            "credential_id": self.credential.credential_id.hex(), "aaguid": self.credential.aaguid.hex(),
            "registration_flags": auth_data.flags, "registration_counter": auth_data.counter, "prf_enabled": enabled}
        if enabled is not True:
            raise RuntimeError(f"key {self.label}: the prf extension was not enabled at registration (Windows or key "
                               "does not pass hmac-secret); stopped as the protocol requires")

    def prf(self, salt: bytes) -> bytes:
        options, state = self.server.authenticate_begin([self.credential], user_verification=UV)
        request = replace(options.public_key, hints=e34hw.HINT, extensions={"prf": {"eval": {"first": salt}}})
        response = self.client.get_assertion(request).get_response(0)
        self.server.authenticate_complete(state, [self.credential], response)
        ad = response.response.authenticator_data
        _, first = prf_output(response)
        self.report["keys"][self.label].setdefault("prf_calls", []).append(
            {"flags": ad.flags, "user_verified": bool(ad.flags & 0x04), "counter": ad.counter, "prf_returned": first is not None})
        if first is None or len(first) != 32:
            raise RuntimeError(f"key {self.label}: no prf result")
        return first


def pause(text):
    input(f"\n{text}\nDruk op Enter als de sleutel klaar is... ")


def exercise(client, carrier: Path, out: Path, report: dict):
    from experiments.datalense_copy import sealed_manifest as sm
    sm.READER, sm.WRITERS["BOUND"] = FIX / "VsecIndexPackReader.cs", FIX / "VsecIndexPackWriter.cs"
    server = Fido2Server(PublicKeyCredentialRpEntity(id=RP_ID, name="VSEC DataLense context"),
                         verify_origin=lambda origin: origin == ORIGIN)
    server.timeout = 90000
    server.allowed_algorithms = [PublicKeyCredentialParameters(type=PublicKeyCredentialType.PUBLIC_KEY, alg=-7)]
    keys = {label: Key(label, client, server, report) for label in ("A", "B")}
    report["phase"] = "registration"
    for label, key in keys.items():
        pause(f"Steek sleutel {label} in (de andere eruit). Windows vraagt om registratie met PIN en aanraking.")
        key.enroll()
    report["phase"] = "provisioning"
    context = secrets.token_bytes(28)
    cached = {}
    entries = []
    for label, key in keys.items():
        pause(f"Steek sleutel {label} in. Windows vraagt de sleutel om het geheim voor het verpakken.")
        salt = secrets.token_bytes(32)
        cached[(label, salt)] = key.prf(salt)                     # asked now, while this key is plugged in
        entries.append((label, key.credential.credential_id, lambda s, label=label: cached[(label, s)], salt))
    doc = wrap.provision(context, entries)
    (carrier / "start").mkdir(parents=True, exist_ok=True)
    (carrier / "start" / "vsec-context.json").write_text(wrap.dumps(doc), encoding="utf-8")
    store = carrier / "DataLens" / "runtime" / "lab"
    store.mkdir(parents=True)
    temp = Path(tempfile.mkdtemp(prefix="vsec-context-"))      # the truth and the pack map stay off the stick and the run
    operator = temp / "operator-only"
    operator.mkdir()
    truth = sm.cells()
    (operator / "cells.json").write_text(json.dumps(truth))
    dll = sm.build_probe("BOUND", operator)
    sm.probe(dll, "build", store, operator / "cells.json", context.hex().upper(), operator / "map.json")
    want = {f"{x['invoice']}/{x['field']}": x["value"] for x in truth}

    def read(ctx):
        if ctx is None:
            return 0
        got = json.loads(sm.probe(dll, "read", store, operator / "map.json",
                                  env={"VSEC_DATALENSE_HARDWARE_CONTEXT_HEX": ctx.hex().upper()}))
        return sum(r["ok"] and r["value"] == want[r["key"]] for r in got)

    rows = report["situations"]
    files = [p for p in carrier.rglob("*") if p.is_file()]
    rows["B1"] = {"packs_written": len(json.loads((operator / "map.json").read_text())),
                  "context_found_on_carrier": any(context in p.read_bytes() or context.hex().encode() in p.read_bytes().lower()
                                                  for p in files)}
    report["phase"] = "opening"
    for label in ("A", "B"):
        pause(f"Steek sleutel {label} in. Windows vraagt de sleutel om de context te openen.")
        opened = wrap.open_context(doc, keys[label].credential.credential_id, keys[label].prf)
        rows["B2" if label == "A" else "B3"] = {"context_opened": opened == context, "values_read": read(opened)}
    report["phase"] = "copy without a key"
    copy = temp / "carrier-copy"
    shutil.copytree(carrier, copy)
    found = observer.candidates(copy)
    rows["B4"] = {"candidates": sum(len(v) for v in found.values()), "where": sorted({w for v in found.values() for w in v}),
                  "values_read_with_candidates": max([read(bytes.fromhex(h)) for h in found] or [0])}
    stranger = SoftwarePrfKey()
    rows["B5"] = {"unregistered_key_opens": wrap.open_context(doc, stranger.credential_id, stranger.prf) is not None
                  or wrap.open_context(doc, keys["A"].credential.credential_id, stranger.prf) is not None}
    swapped = json.loads(json.dumps(doc))
    swapped["keys"][1]["wrapped"], swapped["keys"][1]["nonce"] = doc["keys"][0]["wrapped"], doc["keys"][0]["nonce"]
    b_salt = bytes.fromhex(doc["keys"][1]["salt"])
    rows["B6"] = {"swapped_entry_opens": wrap.open_context(swapped, keys["B"].credential.credential_id,
                                                           lambda s: cached[("B", b_salt)] if s == b_salt else keys["B"].prf(s)) is not None}
    report["phase"] = "cancelled verification"
    pause("Laatste stap (B7): steek sleutel A in. Windows vraagt om de PIN: ANNULEER die prompt bewust.")
    try:
        opened = wrap.open_context(doc, keys["A"].credential.credential_id, keys["A"].prf)
        rows["B7"] = {"context_without_verification": opened is not None, "error": None}
    except Exception as error:
        rows["B7"] = {"context_without_verification": False, "error": f"{type(error).__name__}: {error}"}
    shutil.rmtree(temp, ignore_errors=True)
    report["phase"] = "complete"


def expectations(rows):
    return {"B1 provisioned, no context on the stick": rows["B1"]["packs_written"] == 96 and not rows["B1"]["context_found_on_carrier"],
            "B2 key A reads 96 of 96": rows["B2"]["values_read"] == 96,
            "B3 key B reads 96 of 96": rows["B3"]["values_read"] == 96,
            "B4 a copy without a key: no context, 0 read": rows["B4"]["candidates"] == 0 and rows["B4"]["values_read_with_candidates"] == 0,
            "B5 an unregistered key opens nothing": not rows["B5"]["unregistered_key_opens"],
            "B6 a swapped entry opens nothing": not rows["B6"]["swapped_entry_opens"],
            "B7 no context without user verification": not rows["B7"]["context_without_verification"]}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--check", action="store_true", help="initialize the Windows API only")
    ap.add_argument("--carrier", type=Path, help="root of an EMPTY test USB stick")
    ap.add_argument("--out", type=Path, default=ROOT.parent / "DataLense-context-metingen")
    args = ap.parse_args()
    if args.check:
        e34hw.windows_client()
        subprocess.run(["dotnet", "--version"], check=True)
        print("Windows WebAuthn API en .NET beschikbaar. Geen credential aangemaakt.")
        return 0
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:8]
    out = args.out / run_id
    out.mkdir(parents=True)
    report = dict(run_id=run_id, mode="windows-webauthn", phase="checkout", os=platform.platform(),
                  python=platform.python_version(), fido2=version("fido2"), cryptography=version("cryptography"),
                  protocol=PROTOCOL, keys={}, situations={}, passed=False)
    sources = [Path(__file__), ROOT / "experiments/datalense_context/wrap.py", ROOT / "experiments/datalense_context/observer.py",
               ROOT / "experiments/datalense_context/software.py", ROOT / "experiments/datalense_copy/sealed_manifest.py",
               ROOT / "experiments/datalense_copy/probe/Program.cs", FIX / "VsecIndexPackReader.cs",
               FIX / "VsecIndexPackWriter.cs", ROOT / PROTOCOL]
    try:
        git = lambda *a: subprocess.check_output(["git", "-C", str(ROOT), *a], text=True).strip()
        report["git_commit"] = git("rev-parse", "HEAD")
        report["git_dirty"] = bool(git("status", "--porcelain", "--untracked-files=all"))
        if report["git_dirty"] or out.resolve().is_relative_to(ROOT.resolve()):
            raise ValueError("requires a clean checkout and an output folder outside it")
        carrier = args.carrier
        if carrier is None or not carrier.is_dir():
            raise ValueError("--carrier must be the root of the test stick")
        present = [p.name for p in carrier.iterdir() if p.name not in ("System Volume Information", "$RECYCLE.BIN")]
        if present:
            raise ValueError(f"the carrier is not empty ({len(present)} entries); use an empty test stick")
        report["phase"] = "client initialization"
        exercise(e34hw.windows_client(), carrier, out, report)
        report["expectations_from_the_protocol"] = checks = expectations(report["situations"])
        report["expectations_met"], report["expectations_total"] = sum(checks.values()), len(checks)
        report["passed"] = all(checks.values())
    except (Exception, KeyboardInterrupt) as error:
        report["error"] = f"{type(error).__name__}: {error}"
        print(report["error"], file=sys.stderr)
    finally:
        (out / "stdout.json").write_text(json.dumps(report, indent=2, default=str), encoding="utf-8")
        (out / "manifest.json").write_text(json.dumps(
            {"artifacts": {p.name: sha256(p.read_bytes()).hexdigest() for p in out.iterdir() if p.is_file()},
             "sources": {p.relative_to(ROOT).as_posix(): sha256(p.read_bytes()).hexdigest() for p in sources if p.is_file()}},
            indent=2), encoding="utf-8")
    print(out.resolve(), "PASS" if report["passed"] else "INCOMPLETE / FAIL")
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
