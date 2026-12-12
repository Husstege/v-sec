"""Evaluator for the native VLM JSON contract format v1 (evidence/vlm/native-json-v1.md).

Written from the format description and the decision fixtures archived in
bdab1bc. It is not Emil Husstege's VLM implementation; it reads the same JSON
contract so that both evaluators decide on the same contract without an adapter.

Contract: FLOW, VERSION (1), CONTEXT (name -> text | bool | int | text_list),
ROUTE (NAME, GUARD [FIELD, OP eq|in, VALUE], ACTION hold|revise|publish_gate,
ARGS output -> context field), DEFAULT (DENY).

Outcome: {"route", "action", "args", "context_hash", "contract_hash"} or
{"error": CODE}. Error codes checked against the native fixtures: DUPLICATE_KEY,
FIELD_UNKNOWN, GUARD_TYPE_ERROR, CONTEXT_FIELDS_ERROR, CONTEXT_TYPE_ERROR,
DEFAULT_DENY, ROUTE_CONFLICT, ACTION_DENIED. Not covered by a fixture, so the
code is this evaluator's choice: CONTRACT_INVALID (schema violations, duplicate
route names, malformed JSON). Every error is a denial.
"""

from __future__ import annotations

import hashlib
import json

TYPES = ("text", "bool", "int", "text_list")
ACTIONS = ("hold", "revise", "publish_gate")


class LabError(Exception):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


def canon_hash(obj) -> str:
    return hashlib.sha256(json.dumps(obj, sort_keys=True, separators=(",", ":"),
                                     ensure_ascii=False).encode("utf-8")).hexdigest()


def _no_duplicates(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise LabError("DUPLICATE_KEY")
    return dict(pairs)


def is_type(t, v) -> bool:
    if t == "text":
        return isinstance(v, str)
    if t == "bool":
        return isinstance(v, bool)
    if t == "int":
        return isinstance(v, int) and not isinstance(v, bool)
    if t == "text_list":
        return isinstance(v, list) and all(isinstance(x, str) for x in v)
    return False


def load(text: str) -> dict:
    """Parse and validate a contract. Raises LabError."""
    try:
        c = json.loads(text, object_pairs_hook=_no_duplicates)
    except LabError:
        raise
    except Exception:
        raise LabError("CONTRACT_INVALID")
    validate(c)
    return c


def validate(c) -> None:
    def need(ok):
        if not ok:
            raise LabError("CONTRACT_INVALID")

    need(isinstance(c, dict) and set(c) == {"FLOW", "VERSION", "CONTEXT", "ROUTE", "DEFAULT"})
    need(isinstance(c["FLOW"], str) and c["FLOW"] != "")
    need(c["VERSION"] == 1 and isinstance(c["VERSION"], int) and not isinstance(c["VERSION"], bool))
    need(c["DEFAULT"] == "DENY")
    ctx = c["CONTEXT"]
    need(isinstance(ctx, dict) and ctx and all(isinstance(t, str) and t in TYPES for t in ctx.values()))
    routes = c["ROUTE"]
    need(isinstance(routes, list) and routes)
    names = []
    for r in routes:
        need(isinstance(r, dict) and set(r) == {"NAME", "GUARD", "ACTION", "ARGS"})
        need(isinstance(r["NAME"], str) and r["NAME"] != "")
        need(isinstance(r["ACTION"], str) and r["ACTION"] in ACTIONS)
        need(isinstance(r["ARGS"], dict) and all(isinstance(v, str) for v in r["ARGS"].values()))
        need(isinstance(r["GUARD"], list) and r["GUARD"])
        for g in r["GUARD"]:
            need(isinstance(g, dict) and set(g) == {"FIELD", "OP", "VALUE"})
            need(isinstance(g["FIELD"], str) and g["OP"] in ("eq", "in"))
        names.append(r["NAME"])
    need(len(names) == len(set(names)))
    for r in routes:                                   # references and literal types
        for g in r["GUARD"]:
            if g["FIELD"] not in ctx:
                raise LabError("FIELD_UNKNOWN")
        for field in r["ARGS"].values():
            if field not in ctx:
                raise LabError("FIELD_UNKNOWN")
        for g in r["GUARD"]:
            t = ctx[g["FIELD"]]
            if g["OP"] == "eq":
                ok = is_type(t, g["VALUE"])
            else:
                ok = isinstance(g["VALUE"], list) and g["VALUE"] and all(is_type(t, v) for v in g["VALUE"])
            if not ok:
                raise LabError("GUARD_TYPE_ERROR")


def evaluate(contract: dict, context, allowed_actions) -> dict:
    """Decide on a validated contract. Returns the outcome dict; errors as {"error": code}."""
    decl = contract["CONTEXT"]
    if not isinstance(context, dict) or set(context) != set(decl):
        return {"error": "CONTEXT_FIELDS_ERROR"}
    if not all(is_type(decl[k], context[k]) for k in decl):
        return {"error": "CONTEXT_TYPE_ERROR"}

    def holds(g):
        v = context[g["FIELD"]]
        return v == g["VALUE"] if g["OP"] == "eq" else v in g["VALUE"]

    matched = [r for r in contract["ROUTE"] if all(holds(g) for g in r["GUARD"])]
    if not matched:
        return {"error": "DEFAULT_DENY"}
    if len(matched) > 1:
        return {"error": "ROUTE_CONFLICT"}
    r = matched[0]
    if r["ACTION"] not in allowed_actions:
        return {"error": "ACTION_DENIED"}
    return {"route": r["NAME"], "action": r["ACTION"], "args": {k: context[f] for k, f in r["ARGS"].items()},
            "context_hash": canon_hash(context), "contract_hash": canon_hash(contract)}


def decide_text(text: str, context, allowed_actions=("publish_gate",)) -> dict:
    try:
        c = load(text)
    except LabError as e:
        return {"error": e.code}
    return evaluate(c, context, allowed_actions)


def allowed(outcome) -> bool:
    return "error" not in outcome
