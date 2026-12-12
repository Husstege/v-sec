"""Part B of docs/DATALENSE_CONTEXT_PROTOCOL.md, logic only, with software stand-ins for the keys."""

import json
import secrets

from experiments.datalense_context import wrap
from experiments.datalense_context.software import SoftwarePrfKey


def setup():
    a, b = SoftwarePrfKey(), SoftwarePrfKey()
    ctx = secrets.token_bytes(28)
    doc = wrap.provision(ctx, [("A", a.credential_id, a.prf), ("B", b.credential_id, b.prf)])
    return a, b, ctx, doc


def test_both_registered_keys_open_the_context_and_nothing_secret_is_stored():
    a, b, ctx, doc = setup()
    assert wrap.open_context(doc, a.credential_id, a.prf) == ctx
    assert wrap.open_context(doc, b.credential_id, b.prf) == ctx
    text = wrap.dumps(doc)
    assert ctx.hex() not in text.lower() and ctx.hex().upper() not in text


def test_an_unregistered_key_a_swapped_entry_and_no_user_verification_open_nothing():
    a, b, ctx, doc = setup()
    c = SoftwarePrfKey()
    assert wrap.open_context(doc, c.credential_id, c.prf) is None                  # not registered
    assert wrap.open_context(doc, a.credential_id, c.prf) is None                  # right id, wrong key
    swapped = json.loads(json.dumps(doc))
    swapped["keys"][1]["wrapped"], swapped["keys"][1]["nonce"] = doc["keys"][0]["wrapped"], doc["keys"][0]["nonce"]
    assert wrap.open_context(swapped, b.credential_id, b.prf) is None              # A's wrapping under B's id
    assert wrap.open_context(doc, a.credential_id, lambda s: a.prf(s, user_verified=False)) is None
