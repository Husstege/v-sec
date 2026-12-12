"""The Python probes of docs/REVIEW_REPAIRS_PROTOCOL.md against this checkout (the repaired code)."""

import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def test_probes_refuse_on_the_repaired_code(tmp_path):
    r = subprocess.run([sys.executable, "-B", str(ROOT / "experiments/review_checks/probes.py"), str(tmp_path)], cwd=ROOT,
                       capture_output=True, text=True, timeout=600, env={**os.environ, "PYTHONPATH": str(ROOT)})
    assert r.returncode == 0, r.stderr[-2000:]
    o = json.loads(r.stdout.strip().splitlines()[-1])
    assert o["version"] == "REPAIRED"
    assert o["A1_shares_opened_by_unapproved_key"] == 0 and o["A1_approval_roles_shares_released_to_unapproved_key"] == 0
    assert o["A1b_shares_to_the_right_key_after_a_refused_attempt"] == 2
    assert o["A2_units_released_with_one_unit_of_budget_left"] == 1 and o["A2b_prepares_accepted_with_one_nonce"] == 1
    assert not (o["A3_old_unfreeze_replayed_accepted"] or o["A3_old_freeze_replayed_after_unfreeze_accepted"]
                or o["A3_old_contract_update_replayed_accepted"] or o["A3d_old_freeze_arriving_late_accepted"])
    assert o["A3b_unfreeze_after_one_sided_freeze_accepted_by_both"] and o["A3c_joint_unfreeze_after_high_freeze_accepted"]
    assert 0 == o["A5_shares_after_revocation_undone_in_broker"] == o["A5_shares_after_broker_clock_turned_back"] \
        == o["A5b_amount_shares_with_another_record_in_the_broker"] == o["A5c_shares_after_revocation_before_first_use"]
    assert not o["A8_task_with_control_characters_accepted"]
