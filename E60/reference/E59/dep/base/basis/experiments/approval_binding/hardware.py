"""Interactive Windows WebAuthn integration for the synthetic E34 release."""
import argparse
from dataclasses import replace
from datetime import datetime, timezone
from hashlib import sha256
from importlib.metadata import version
import json
from pathlib import Path
import platform
import subprocess
import sys
import tempfile
import time
import uuid

from fido2.client import DefaultClientDataCollector
from fido2.server import Fido2Server
from fido2.webauthn import (
    AuthenticatorAttachment, PublicKeyCredentialHint, PublicKeyCredentialParameters,
    PublicKeyCredentialRpEntity, PublicKeyCredentialType, PublicKeyCredentialUserEntity,
    ResidentKeyRequirement, UserVerificationRequirement,
)

from experiments.approval_binding import run as e34

UV = UserVerificationRequirement.REQUIRED
HINT = [PublicKeyCredentialHint.SECURITY_KEY]
PROTOCOL = "docs/APPROVAL_BINDING_HARDWARE_PROTOCOL.md"


class WallClock:
    def now(self):
        return int(time.time())


def windows_client():
    from fido2.client.windows import WindowsClient
    if not WindowsClient.is_available():
        raise RuntimeError("Windows WebAuthn API unavailable")
    return WindowsClient(DefaultClientDataCollector(e34.ORIGIN))


def enroll(client, algorithm, evidence):
    server = Fido2Server(PublicKeyCredentialRpEntity(id=e34.RP_ID, name="VSEC E34"),
                         verify_origin=lambda origin: origin == e34.ORIGIN)
    server.timeout = 90000
    server.allowed_algorithms = [PublicKeyCredentialParameters(
        type=PublicKeyCredentialType.PUBLIC_KEY, alg=e34.COSE_ALGORITHM[algorithm])]
    options, state = server.register_begin(
        PublicKeyCredentialUserEntity(id=uuid.uuid4().bytes, name="VSEC-testbeheerder"),
        resident_key_requirement=ResidentKeyRequirement.DISCOURAGED,
        user_verification=UV, authenticator_attachment=AuthenticatorAttachment.CROSS_PLATFORM)
    creation = replace(options.public_key, hints=HINT)
    evidence["registration_options"] = dict(creation)
    response = client.make_credential(creation)
    auth_data = server.register_complete(state, response)
    evidence["counter"]["registration"] = auth_data.counter
    credential = auth_data.credential_data
    if credential is None or response.raw_id != credential.credential_id:
        raise ValueError("Registration credential ID mismatch")
    if credential.public_key[3] != e34.COSE_ALGORITHM[algorithm]:
        raise ValueError("Registered algorithm differs from requested algorithm")
    evidence["registration_response"] = dict(response)
    return server, credential


def check_lookup(world, report, label, agent, field, allowed):
    row = world.lookup(agent, field)
    report["lookups"].append(dict(step=label, **row))
    if allowed:
        ok = (row["result"] == "released" and row["value_ok"] is True
              and row["shares"] == 2 and row["ciphertext_bytes"] == 35)
    else:
        ok = (row["result"] == "denied" and row["shares"] == 0
              and row["ciphertext_bytes"] == 0 and not row["readable"])
    if not ok:
        raise RuntimeError(f"Unexpected E34 response at {label}: {row}")


def exercise(client, algorithm, out, report, confirm):
    report["phase"] = "registration"
    server, credential = enroll(client, algorithm, report)
    with tempfile.TemporaryDirectory(prefix="vsec-e34-") as temp:
        world = e34.World(Path(temp), "key", credential=credential, clock=WallClock())
        try:
            check_lookup(world, report, "before approval", "Grok", "status", False)
            record = world.broker.issue("Grok", ["status"], 10, "Maandrapport betaalstatus")
            report.update(phase="approval", record=record, display=e34.render(record))
            print(report["display"], flush=True)
            if not confirm():
                raise RuntimeError("Approval cancelled by operator")
            options, state = server.authenticate_begin([credential], user_verification=UV,
                                                       challenge=e34.challenge(record))
            request = replace(options.public_key, hints=HINT)
            report["assertion_options"] = dict(request)
            started = time.monotonic()
            assertion = client.get_assertion(request).get_response(0)
            report["assertion_wait_ms"] = round((time.monotonic()-started)*1000, 1)
            counter = report["counter"]
            counter["assertion"] = assertion.response.authenticator_data.counter
            counter["approval_id"] = record["approval_id"]
            counter["status"] = "received_unverified"
            server.authenticate_complete(state, [credential], assertion)
            report["assertion_response"] = dict(assertion)
            report["phase"] = "counter check"
            if counter["registration"] == counter["assertion"] == 0:
                counter["status"] = "counter_unavailable"
                raise ValueError("Both counters are zero; hardware acceptance requires an observable increase")
            if counter["assertion"] <= counter["registration"]:
                counter["status"] = "counter_not_increasing"
                raise ValueError("Assertion counter did not exceed registration counter")
            counter["status"] = "increased"
            report["signature_bytes"] = len(assertion.response.signature)
            report["binding_checks"] = {}
            for name, change in (("field", {"fields": ["amount"]}),
                                 ("recipient", {"destination_sha256": "0"*64})):
                verifier = e34.ApprovalVerifier(bytes(credential))
                accepted, reason = verifier.check(record | change, assertion)
                report["binding_checks"][name] = {"accepted": accepted, "reason": reason}
                if accepted:
                    raise RuntimeError(f"Assertion accepted for changed {name}")
            report["phase"] = "broker intake"
            ok, reason = world.broker.submit(record, assertion)
            report["intake"] = {"ok": ok, "reason": reason}
            if not ok:
                raise RuntimeError(reason)
            report["phase"] = "lookups"
            for index in range(3):
                check_lookup(world, report, f"approved {index+1}", "Grok", "status", True)
            for agent, field in [("Grok","amount"),("Grok","iban"),("GPT","status")]:
                check_lookup(world, report, "outside approval", agent, field, False)
            world.revoke("Grok")
            check_lookup(world, report, "revoked", "Grok", "status", False)
            report["phase"] = "complete"
        finally:
            world.close()
            (out/"broker-audit.jsonl").write_bytes(world.audit.read_bytes())


def execute(mode, algorithm, parent, client_factory, confirm):
    run_id = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ-") + uuid.uuid4().hex[:8]
    out = parent / run_id
    out.mkdir(parents=True)
    report = dict(run_id=run_id, mode=mode, algorithm=algorithm, phase="client initialization",
                  os=platform.platform(), python=platform.python_version(), fido2=version("fido2"),
                  cryptography=version("cryptography"), protocol=PROTOCOL,
                  counter=dict(registration=None, assertion=None, status="not_observed"),
                  lookups=[], passed=False)
    sources = [Path(__file__), Path(e34.__file__), Path(e34.wire.__file__), Path(e34.vsec_broker.__file__),
               e34.ROOT / PROTOCOL, e34.HERE / "authenticator.py", e34.ROOT / "experiments/k9_vault/run.py",
               e34.ROOT / "experiments/vlm_gate/cosign.py", e34.ROOT / "experiments/vlm_gate/run.py"]
    try:
        def git(*args):
            return subprocess.check_output(["git", "-C", str(e34.ROOT), *args], text=True).strip()
        report["git_commit"] = git("rev-parse", "HEAD")
        report["git_dirty"] = bool(git("status", "--porcelain", "--untracked-files=all"))
        if mode == "windows-webauthn":
            report["phase"] = "checkout"
            git("ls-files", "--error-unmatch", "--", *(p.relative_to(e34.ROOT).as_posix() for p in sources))
            if report["git_dirty"] or out.resolve().is_relative_to(e34.ROOT.resolve()):
                raise ValueError("Hardware run requires clean checkout and external output directory")
        report["phase"] = "client initialization"
        exercise(client_factory(), algorithm, out, report, confirm)
        report["passed"] = True
    except (Exception, KeyboardInterrupt) as error:
        report["error"] = f"{type(error).__name__}: {error}"
        print(report["error"], file=sys.stderr)
    finally:
        def save(name, value):
            (out/name).write_text(json.dumps(value, indent=2, ensure_ascii=False), encoding="utf-8")
        save("stdout.json", report)
        save("manifest.json", {"artifacts": {p.name: sha256(p.read_bytes()).hexdigest() for p in out.iterdir()},
             "sources": {p.relative_to(e34.ROOT).as_posix(): sha256(p.read_bytes()).hexdigest()
                         for p in sources if p.is_file()}})
    print(out.resolve(), "PASS" if report["passed"] else "INCOMPLETE / FAIL")
    return report["passed"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true", help="Initialize Windows API without registration or prompt")
    parser.add_argument("--algorithm", choices=sorted(e34.COSE_ALGORITHM), default="ES256")
    parser.add_argument("--out", type=Path, default=e34.ROOT.parent/"E34-hardware-metingen")
    args = parser.parse_args()
    if args.check:
        windows_client()
        print("Windows WebAuthn API beschikbaar. Geen credential aangemaakt.")
        return 0
    print("Gebruik een externe testsleutel. Registratie en taakgoedkeuring geven afzonderlijke Windows-prompts.")
    ok = execute("windows-webauthn", args.algorithm, args.out, windows_client,
                 lambda: input("Klopt dit record? Typ JA om de sleutel te gebruiken: ").strip() == "JA")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
