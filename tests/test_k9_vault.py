"""K9: the VSEC arm and the bookkeeping of the comparison. The Vault arms need the product's binary and are skipped
without it (set VAULT_BINARY to run them)."""

import os
from pathlib import Path

import pytest

from experiments.k9_vault import run as k9


def test_vsec_arm_releases_by_right_and_refuses_what_an_observer_can_do(tmp_path):
    v = k9.Vsec(tmp_path, "t")
    try:
        got = {(c, f): v.lookup(c, f) for c in k9.CLIENTS for f in k9.FIELDS}
        for (client, field), r in got.items():
            allowed = field in k9.RIGHTS[client]
            assert (r["value"] not in ("DENIED", "REFUSED")) is allowed, (client, field)
            assert (r["shares"], r["ciphertext_bytes_read"]) == ((2, r["ciphertext_bytes_sent"]) if allowed else (0, 0))
            assert r["plaintext_in_service_response"] is False
        assert got["Claude", "amount"]["value"] == got["Grok", "amount"]["value"] == v.truth("amount")
        assert got["GPT", "status"]["value"] == v.truth("status") == "SETTLED"
        seen = got["Grok", "status"]["msg"]
        assert v.lookup("Grok", "status", msg=seen)["value"] == "REFUSED"          # exact replay
        v.broker.hosts[0].compromised = True                                      # one role signs anything
        r = v.lookup("GPT", "iban")
        assert r["value"] == "DENIED" and r["shares"] == 1
        assert v.refused_http == 1
    finally:
        v.close()


def test_omission_subsets_and_policy_text():
    assert k9.Vault.decrypt_policy(["status"]) == 'path "transit/decrypt/inv427-status" { capabilities = ["update"] }'
    assert "transit" not in k9.Vault.decrypt_policy([])
    assert k9.outside_rights("GPT", "amount") and not k9.outside_rights("Grok", "amount")
    assert k9.outside_rights("Grok", "amount", revoked=("Grok",))


@pytest.mark.skipif(not os.environ.get("VAULT_BINARY"), reason="needs the Vault binary")
def test_full_comparison_against_a_local_vault(tmp_path):
    import json
    assert k9.main(["--vault", os.environ["VAULT_BINARY"], "--out", str(tmp_path)]) == 0
    result = json.loads(next(Path(tmp_path).glob("*/stdout.json")).read_text())
    assert result["expectations_met"] == result["expectations_total"] == 14
    for arm in k9.ARMS:
        assert result["summary"][arm]["S1"]["decisions_as_expected"] == 18
    assert result["summary"]["VAULT_DIRECT"]["S8"]["ciphertext_bytes_in_client_hands_on_refusal"] > 0


def test_vsec_arm_refuses_a_response_that_is_not_the_brokers(tmp_path, monkeypatch):
    v = k9.Vsec(tmp_path, "sig")
    try:
        real = v.post
        def forged(msg):
            status, envelope, raw = real(msg)
            envelope["body"]["request_hash"] = "00" * 32
            return status, envelope, raw
        monkeypatch.setattr(v, "post", forged)
        with pytest.raises(Exception):
            v.lookup("GPT", "status")
    finally:
        v.close()
