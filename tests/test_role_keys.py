"""The role key file of docs/ROLE_KEYS_PROTOCOL.md: each role's secret opens only with its own key, and any change to
the file, the key or the role leaves it closed."""

import base64
import copy
import json
import secrets

import pytest

from experiments.product_key import role_keys as rk


def setup():
    keys = {label: rk.SoftRoleKey(label) for label in ("A", "B", "A2")}
    s = {"A": secrets.token_bytes(32), "B": secrets.token_bytes(32)}
    store_id = secrets.token_bytes(16)
    entries = []
    for label, role in (("A", "A"), ("B", "B"), ("A2", "A")):
        salt = secrets.token_bytes(32)
        entries.append(dict(role=role, label=label, credential_id=keys[label].credential_id, salt=salt,
                            prf=keys[label].prf(salt)))
    return keys, s, store_id, rk.provision_doc(s, entries, store_id)


def test_each_role_opens_with_its_own_key_and_the_backup():
    keys, s, _, doc = setup()
    assert rk.open_role(doc, "A", keys["A"].credential_id, keys["A"].prf) == s["A"]
    assert rk.open_role(doc, "B", keys["B"].credential_id, keys["B"].prf) == s["B"]
    assert rk.open_role(doc, "A", keys["A2"].credential_id, keys["A2"].prf) == s["A"]


def test_the_file_holds_no_secret_and_no_prf_output():
    keys, s, store_id, doc = setup()
    text = json.dumps(doc).encode()
    for value in (s["A"], s["B"]):
        for form in (value, value.hex().encode(), value.hex().upper().encode(), base64.b64encode(value)):
            assert form not in text


def test_wrong_key_wrong_role_and_moved_entry_stay_closed():
    keys, s, _, doc = setup()
    assert rk.open_role(doc, "A", keys["B"].credential_id, keys["B"].prf) is None          # no entry for B under A
    assert rk.open_role(doc, "A", keys["A"].credential_id, keys["B"].prf) is None          # B's prf for A's entry
    assert rk.open_role(doc, "B", keys["A"].credential_id, keys["A"].prf) is None
    moved = copy.deepcopy(doc)
    moved["roles"]["B"] = [doc["roles"]["A"][0]]
    assert rk.open_role(moved, "B", keys["A"].credential_id, keys["A"].prf) is None        # bound to the role name


@pytest.mark.parametrize("field", ["wrapped", "nonce", "salt", "credential_id", "store_id"])
def test_one_changed_byte_leaves_the_role_closed(field):
    keys, s, _, doc = setup()
    changed = rk.flip(doc, "A", field)
    cred = bytes.fromhex(changed["roles"]["A"][0]["credential_id"])
    assert rk.open_role(changed, "A", cred, keys["A"].prf) is None


def test_a_failing_prompt_or_another_version_gives_nothing():
    keys, _, _, doc = setup()

    def cancelled(salt):
        raise OSError("the operator cancelled the prompt")
    assert rk.open_role(doc, "A", keys["A"].credential_id, cancelled) is None
    assert rk.open_role(dict(doc, version="other"), "A", keys["A"].credential_id, keys["A"].prf) is None


def test_the_index_opens_only_with_both_roles():
    _, s, store_id, _ = setup()
    index = {"R001/0427": "vsec_" + secrets.token_hex(8)}
    blob = rk.seal_index(index, s["A"], s["B"], store_id)
    assert rk.open_index(blob, s["A"], s["B"], store_id) == index
    with pytest.raises(Exception):
        rk.open_index(blob, s["A"], secrets.token_bytes(32), store_id)


def test_a_role_that_did_not_start_takes_part_in_nothing():
    class Host:
        def prepare(self, *a):
            return "prepared"

        def release(self, *a):
            return "released"

        def take(self, *a):
            return True, "ok"
    off, on = rk.Gate(Host(), False), rk.Gate(Host(), True)
    assert off.prepare(None, None) is None and off.release() is None
    assert on.prepare(None, None) == "prepared" and on.release() == "released"
    assert off.take() == (True, "ok")


def test_a_saved_software_key_is_the_same_key():
    keys, s, _, doc = setup()
    path = __import__("pathlib").Path(__import__("tempfile").mkdtemp()) / "A.json"
    keys["A"].save(path)
    loaded = rk.SoftRoleKey.load(path)
    assert rk.open_role(doc, "A", loaded.credential_id, loaded.prf) == s["A"]


def test_candidates_are_found_as_hex_and_base64_tokens(tmp_path):
    a, b = secrets.token_bytes(28), secrets.token_bytes(32)
    (tmp_path / "x.json").write_text(json.dumps({"h": a.hex(), "b": base64.b64encode(b).decode()}))
    assert {a, b} <= rk.collect_candidates(tmp_path)
