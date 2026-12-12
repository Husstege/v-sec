"""Part B adapter (experiments/datalense_context/hardware.py) against a simulated Windows client: the E34 software
authenticator for the signatures and a software PRF for hmac-secret. The real run uses the user's keys on Windows."""

import shutil

import pytest
import re
from pathlib import Path
from types import SimpleNamespace
from fido2.utils import websafe_encode
from fido2.webauthn import AuthenticationResponse, RegistrationResponse
from experiments.approval_binding.authenticator import SoftwareAuthenticator
from experiments.datalense_context import hardware as hw
from experiments.datalense_context.software import SoftwarePrfKey

class FakeClient:
    def __init__(self):
        self.devices = {l: (SoftwareAuthenticator(hw.RP_ID, hw.ORIGIN, "ES256"), SoftwarePrfKey()) for l in "AB"}
        self.current, self.cancel = "A", False
    def make_credential(self, options):
        # As python-fido2 2.2.1's Windows client: prf only counts if the parsed input is truthy (not an empty object).
        from fido2.ctap2.extensions import AuthenticatorExtensionsPRFInputs
        asked = bool(AuthenticatorExtensionsPRFInputs.from_dict((options.extensions or {}).get("prf")))
        auth, _ = self.devices[self.current]
        d = dict(auth.make_credential(options.challenge))
        d["clientExtensionResults"] = {"prf": {"enabled": True}} if asked else {}
        return RegistrationResponse.from_dict(d)
    def get_assertion(self, options):
        if self.cancel:
            raise RuntimeError("operation cancelled by the user")
        auth, key = self.devices[self.current]
        salt = options.extensions["prf"]["eval"]["first"]
        if isinstance(salt, str):
            from fido2.utils import websafe_decode; salt = websafe_decode(salt)
        d = dict(auth.get_assertion(options.challenge))
        d["clientExtensionResults"] = {"prf": {"results": {"first": websafe_encode(key.prf(salt))}}}
        r = AuthenticationResponse.from_dict(d)
        return SimpleNamespace(get_response=lambda i: r)



@pytest.mark.skipif(shutil.which("dotnet") is None, reason="needs the .NET 8 SDK")
def test_adapter_meets_every_expectation_with_simulated_keys(tmp_path, monkeypatch):
    client = FakeClient()

    def pause(text):
        m = re.search(r"sleutel ([AB])", text)
        client.current = m.group(1) if m else client.current
        client.cancel = "ANNULEER" in text
    monkeypatch.setattr(hw, "pause", pause)
    carrier, out = tmp_path / "stick", tmp_path / "out"
    carrier.mkdir()
    out.mkdir()
    report = dict(keys={}, situations={})
    hw.exercise(client, carrier, out, report)
    assert all(hw.expectations(report["situations"]).values()), report["situations"]
    assert not any(out.iterdir())                     # truth and copy stayed in a temporary folder
    assert sorted(p.name for p in (carrier / "start").iterdir()) == ["vsec-context.json"]
