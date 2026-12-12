"""E38: the archived clear manifests of the ATF2-2 store copy give away status and amount through their digests."""

from pathlib import Path

from experiments.datalense_copy import digest_recovery

RUN = Path(__file__).resolve().parents[1] / "results" / "runs" / "external-atf2-2-dbcopy"


def test_clear_manifests_give_away_status_and_amount_but_not_iban():
    result = digest_recovery.main(RUN)
    assert result["by_field"]["status"] == {"objects": 32, "recovered": 32, "correct": 32}
    assert result["by_field"]["amount"] == {"objects": 32, "recovered": 32, "correct": 32}
    assert result["by_field"]["iban"]["recovered"] == 0
    assert result["sealed_manifests_readable"] == 0
