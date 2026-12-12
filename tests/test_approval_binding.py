"""Approval binding: a FIDO2 assertion over the approval record gates the release (docs/APPROVAL_BINDING_PROTOCOL.md)."""

import hashlib

import pytest

pytest.importorskip("fido2")

from experiments.approval_binding import run as ab                       # noqa: E402
from experiments.approval_binding.authenticator import SoftwareAuthenticator   # noqa: E402


@pytest.fixture
def world(tmp_path):
    w = ab.World(tmp_path, "t")
    yield w
    w.close()


def test_one_approval_releases_exactly_the_approved_field_for_the_approved_agent(world):
    assert world.approve("Grok", ["status"])["accepted"]
    got = {(c, f): world.lookup(c, f) for c, f in (("Grok", "status"), ("Grok", "amount"), ("Claude", "amount"))}
    assert (got["Grok", "status"]["shares"], got["Grok", "status"]["ciphertext_bytes"]) == (2, 35)
    assert got["Grok", "status"]["value_ok"] and world.device.counter == 1
    for key in (("Grok", "amount"), ("Claude", "amount")):
        assert (got[key]["shares"], got[key]["ciphertext_bytes"], got[key]["readable"]) == (0, 0, False)


@pytest.mark.parametrize("change", ["fields", "destination_sha256", "agent", "not_after", "invoice"])
def test_any_change_after_signing_is_refused(world, change):
    other = world.broker.label_key("Claude")
    tamper = {"fields": lambda r: dict(r, fields=["status", "amount"]),
              "destination_sha256": lambda r: dict(r, destination_sha256=hashlib.sha256(b"x").hexdigest()),
              "agent": lambda r: dict(r, agent_label="Claude", agent_key=other,
                                      destination_sha256=hashlib.sha256(world.broker.registry[other][1]).hexdigest()),
              "not_after": lambda r: dict(r, not_after=r["not_after"] + 3600),
              "invoice": lambda r: dict(r, invoice=428)}[change]
    assert not world.approve("Grok", ["status"], tamper=tamper)["accepted"]
    assert world.lookup("Grok", "status")["shares"] == 0


def test_the_roles_check_the_approval_even_when_the_intake_does_not(world):
    world.broker.intake_check = False
    assert world.approve("Grok", ["status"], tamper=lambda r: dict(r, fields=["amount"]))["accepted"]
    r = world.lookup("Grok", "amount")
    assert (r["shares"], r["ciphertext_bytes"], r["readable"]) == (0, 0, False)
    assert {d["role"] for h in world.broker.hosts for d in h.decisions if not d["ok"]} == {"A", "B"}


def test_authenticator_checks(world):
    for kw in (dict(user_verified=False), dict(user_present=False), dict(origin="https://evil.example"),
               dict(rp_id="evil.example")):
        assert not world.approve("Grok", ["status"], **kw)["accepted"], kw
    record = world.broker.issue("Grok", ["status"], 10, "test")
    assert not world.broker.submit(record, SoftwareAuthenticator(ab.RP_ID, ab.ORIGIN).get_assertion(ab.challenge(record)))[0]
    assert world.approve("Grok", ["status"])["accepted"]
    assert not world.approve("Grok", ["status"], counter=world.device.counter)["accepted"]     # cloned key


def test_revocation_and_expiry(world):
    world.approve("Grok", ["status"], minutes=10)
    assert world.lookup("Grok", "status")["shares"] == 2
    world.advance(11 * 60)
    assert world.lookup("Grok", "status")["shares"] == 0
    world.advance(-11 * 60)
    world.revoke("Grok")
    assert world.lookup("Grok", "status")["shares"] == 0


B2_STORE = "B2 changed field: intake refused or roles refuse, 0 shares, 0 bytes"


def assert_as_after_the_a5_repair(result, total):
    """Since the A5 repair (docs/REVIEW_REPAIRS_PROTOCOL.md) each role keeps the approval it took in itself, so a
    record changed afterwards in the broker's store no longer applies. In that B2 case the approved status is now
    released and the smuggled-in amount stays refused; the registered E34 expectation counted 0 shares for the whole
    case and is therefore the one expectation not met. Every other expectation holds."""
    assert [k for k, v in result["expectations_from_the_protocol"].items() if not v] == [B2_STORE]
    assert result["expectations_met"] == total - 1 and result["expectations_total"] == total
    row = next(r for r in result["rows"] if r["case"] == "approval in the broker's store changed after intake")
    assert [(x["field"], x["shares"]) for x in row["lookups"]] == [("amount", 0), ("status", 2)]
    assert result["summary"]["refused_with_a_share"] == 0


def test_full_run_meets_every_expectation(tmp_path):
    import json
    ab.main(["--out", str(tmp_path)])
    result = json.loads(next(tmp_path.glob("*/stdout.json")).read_text(encoding="utf-8"))
    assert_as_after_the_a5_repair(result, 12)


def test_ml_dsa_65_variant_meets_every_expectation_including_the_downgrade(tmp_path):
    import json
    try:
        ab.main(["--algorithm", "ML-DSA-65", "--out", str(tmp_path)])
    finally:
        ab.ALGORITHM = "ES256"
    result = json.loads(next(tmp_path.glob("*/stdout.json")).read_text(encoding="utf-8"))
    assert result["algorithm"] == "ML-DSA-65" and result["cose_algorithm"] == -49
    assert_as_after_the_a5_repair(result, 16)
    b11 = [r for r in result["rows"] if r["scenario"] == "B11"]
    assert b11[0]["registration"] == {"fido2_accepted": True, "experiment_accepted": False,
                                      "reason": "credential algorithm -7, only -49 is accepted"}
    assert b11[1]["reason"] == "fido2: Invalid signature."


def test_registration_refuses_another_algorithm_than_the_one_asked_for():
    credential, verdict = ab.register_approver(SoftwareAuthenticator(ab.RP_ID, ab.ORIGIN, "ES256"), "ML-DSA-65")
    assert credential is None and verdict["fido2_accepted"] and not verdict["experiment_accepted"]
    credential, verdict = ab.register_approver(SoftwareAuthenticator(ab.RP_ID, ab.ORIGIN, "ML-DSA-65"), "ML-DSA-65")
    assert credential is not None and credential.public_key[3] == -49 and verdict["experiment_accepted"]
