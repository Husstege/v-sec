"""The release contracts of the experiments in the native VLM JSON format v1.

Since E29 (4,893 of 4,893 equal decisions between the native VLM 0.1.1 and the
repository evaluator, without an adapter) key steering in the experiments runs on
these JSON contracts by default. Format v1 has only `eq` and `in`, so the pinned
configuration is compiled into literals and the contract hash pins it.

EVALUATOR selects the evaluator for key steering: "json" (default) or "flow"
(the FLOW test subset, to reproduce runs registered before the switch).
"""

from __future__ import annotations

import json

from experiments.vlm_gate.vlm_json import canon_hash, evaluate, load

EVALUATOR = "json"
ACTIONS = ("publish_gate",)


def _contract(name, context, guards, args):
    c = {"FLOW": name, "VERSION": 1, "CONTEXT": context,
         "ROUTE": [{"NAME": "point_lookup", "GUARD": guards, "ACTION": "publish_gate", "ARGS": args}],
         "DEFAULT": "DENY"}
    return load(json.dumps(c))                         # validated as the native evaluator would


def release_contract(cfg) -> dict:
    """compromise/run.py CONTRACT with its pinned configuration."""
    units = [u for u in range(cfg["units_per_region"]) if u not in cfg["canaries"]]
    return _contract(
        "point_release",
        {"requester": "text", "region": "text", "unit": "int", "version": "int", "used": "int"},
        [{"FIELD": "region", "OP": "in", "VALUE": list(cfg["scope"])},
         {"FIELD": "version", "OP": "eq", "VALUE": cfg["manifest_version"]},
         {"FIELD": "unit", "OP": "in", "VALUE": units},
         {"FIELD": "used", "OP": "in", "VALUE": list(range(cfg["budget"]))}],
        {"region": "region", "unit": "unit", "version": "version"})


def token_release_contract(tables) -> dict:
    """compromise/run.py TOKEN_CONTRACT with the pinned token tables."""
    canary = set(tables["canary_slots"])
    return _contract(
        "point_release_tokens",
        {"requester": "text", "slot": "text", "version": "int", "used": "int"},
        [{"FIELD": "slot", "OP": "in", "VALUE": [s for s in tables["scope_slots"] if s not in canary]},
         {"FIELD": "version", "OP": "eq", "VALUE": tables["manifest_version"]},
         {"FIELD": "used", "OP": "in", "VALUE": list(range(tables["budget"]))}],
        {"slot": "slot", "version": "version"})


def composition_contract(scope, version, units) -> dict:
    """composition/run.py CONTRACT with its host values (scope, manifest version, units per region)."""
    return _contract(
        "point_release",
        {"subject": "text", "region": "text", "unit": "int", "version": "int"},
        [{"FIELD": "region", "OP": "in", "VALUE": list(scope)},
         {"FIELD": "version", "OP": "eq", "VALUE": version},
         {"FIELD": "unit", "OP": "in", "VALUE": list(range(units))}],
        {"region": "region", "unit": "unit", "version": "version"})


def aggregate_contract(scope, version, budget, catalog, min_group, max_group, isolation_field="isolates_small_cell",
                       check_isolation=True) -> dict:
    """aggregate/run.py CONTRACT. Configuration values become literals; a missing value makes compilation fail,
    so there is no contract and every request is refused. Format v1 has no `>=`: the group-size check is
    `group_size in [min_group .. max_group]`, with max_group the number of records in the data set."""
    for value in (scope, version, budget, catalog, min_group, max_group):
        if value is None:
            raise ValueError("configuration value missing; no contract")
    guards = [{"FIELD": "region", "OP": "in", "VALUE": list(scope)},
              {"FIELD": "version", "OP": "eq", "VALUE": version},
              {"FIELD": "used", "OP": "in", "VALUE": list(range(budget))},
              {"FIELD": "projection", "OP": "in", "VALUE": list(catalog)},
              {"FIELD": "group_size", "OP": "in", "VALUE": list(range(min_group, max_group + 1))}]
    if check_isolation:
        guards.append({"FIELD": isolation_field, "OP": "eq", "VALUE": False})
    return _contract(
        "aggregate_projection",
        {"subject": "text", "region": "text", "projection": "text", "version": "int", "used": "int",
         "group_size": "int", "isolates_small_cell": "bool"},
        guards, {"projection": "projection"})


AGGREGATE_FIELDS = ("subject", "region", "projection", "version", "used", "group_size", "isolates_small_cell")


def decide_json(contract, fields, context):
    """Caller rule: the context holds exactly the declared fields, else refused. Returns args or None."""
    if not isinstance(context, dict) or set(context) != set(fields):
        return None
    out = evaluate(contract, context, ACTIONS)
    return None if "error" in out else out["args"]


__all__ = ["EVALUATOR", "release_contract", "token_release_contract", "composition_contract", "aggregate_contract",
           "AGGREGATE_FIELDS", "decide_json", "canon_hash"]
