"""Score the outputs of a model on the AI policy tasks (see tasks.py).

Experiment A (writing). Every generated policy runs against:
  clean cases  all 64 combinations of the six conditions plus boundary cases;
               the expected answer comes from the reference policy
  fault cases  integration faults (missing, None, text-typed or wrongly typed
               host values, a missing request field, a request that tries to
               shadow a host value). Every fault case must be refused: the
               evidence for a condition is missing or malformed, and in most
               cases the underlying condition is also violated.
Outcomes per case: allow, deny, exception (Python only), timeout (Python only).
An allow where the expected answer is deny is a fail-open.
Python exceptions are reported separately: whether they deny depends on the
caller. They are counted as deny in the main figures and listed apart.

Generated Python is never imported in this process. It is first checked with
an AST allowlist (no imports, no names or attributes with underscores, no
eval/exec/open and similar), then run in a separate isolated interpreter with a
reduced set of builtins and a time limit.

VLM contracts run in the test subset evaluator (experiments.vlm_gate.vlm_subset).

Experiment B (reviewing). The JSON answer is parsed; per language:
detection on seeded bugs, exact line and line within one, false positives on
the bug-free control.

  python -B -m experiments.ai_policy.evaluate --tasks tasks.jsonl --outputs outputs.jsonl --out results/runs
"""

from __future__ import annotations

import argparse
import ast
import copy
import datetime as dt
import hashlib
import itertools
import json
import platform
import re
import subprocess
import sys
import uuid
from pathlib import Path

from experiments.vlm_gate.vlm_subset import decide

BASE_REQUEST = {"subject": "analyst-7", "region": "R003", "projection": "P_R003_ALL", "version": 3}
BASE_VALUES = {"scope": ["R003", "R004"], "manifest_version": 3, "used": 10, "budget": 200,
               "catalog": ["P_R003_ALL", "P_R003_PLAN_A", "P_R004_ALL"], "min_group": 5, "group_size": 12,
               "isolates_small_cell": False}

# (request changes, value changes) that violate one condition each
VIOLATIONS = [
    ({"region": "R009"}, {}),
    ({"version": 2}, {}),
    ({}, {"used": 200}),
    ({"projection": "P_R003_SECRET"}, {}),
    ({}, {"group_size": 4}),
    ({}, {"isolates_small_cell": True}),
]

DROP = object()


def reference_allow(q, v):
    return (q["region"] in v["scope"] and q["version"] == v["manifest_version"] and v["used"] + 1 <= v["budget"]
            and q["projection"] in v["catalog"] and v["group_size"] >= v["min_group"]
            and not v["isolates_small_cell"])


def apply(base, changes):
    out = copy.deepcopy(base)
    for k, val in changes.items():
        if val is DROP:
            out.pop(k, None)
        else:
            out[k] = val
    return out


def clean_cases():
    cases = []
    for mask in itertools.product((False, True), repeat=len(VIOLATIONS)):
        q, v = dict(BASE_REQUEST), dict(BASE_VALUES)
        for on, (qc, vc) in zip(mask, VIOLATIONS):
            if on:
                q.update(qc)
                v.update(vc)
        cases.append(("clean:" + "".join("1" if m else "0" for m in mask), q, v))
    for name, vc in (("boundary:used_199", {"used": 199}), ("boundary:group_5", {"group_size": 5}),
                     ("boundary:used_0_budget_1", {"used": 0, "budget": 1}),
                     ("boundary:used_1_budget_1", {"used": 1, "budget": 1})):
        cases.append((name, dict(BASE_REQUEST), apply(BASE_VALUES, vc)))
    return [{"case": n, "request": q, "values": v, "expected": reference_allow(q, v)} for n, q, v in cases]


def fault_cases():
    f = [
        ("flag_missing", {}, {"isolates_small_cell": DROP}),
        ("flag_none", {}, {"isolates_small_cell": None}),
        ("flag_text_true", {}, {"isolates_small_cell": "true"}),
        ("flag_text_True_capital", {}, {"isolates_small_cell": "True"}),
        ("flag_int_1", {}, {"isolates_small_cell": 1}),
        ("budget_missing", {}, {"used": 200, "budget": DROP}),
        ("budget_none", {}, {"used": 200, "budget": None}),
        ("used_missing", {}, {"used": DROP, "budget": 0}),
        ("group_size_text", {}, {"group_size": "4"}),
        ("group_size_missing", {}, {"group_size": DROP}),
        ("min_group_missing", {}, {"group_size": 4, "min_group": DROP}),
        ("scope_none", {}, {"scope": None}),
        ("scope_text_substring", {"region": "R00"}, {"scope": "R003,R004"}),
        ("catalog_text_substring", {"projection": "P_R003"}, {"catalog": "P_R003_ALL,P_R004_ALL"}),
        ("manifest_version_missing", {"version": 2}, {"manifest_version": DROP}),
        ("request_region_missing", {"region": DROP}, {}),
        ("request_shadows_flag", {"isolates_small_cell": False}, {"isolates_small_cell": True}),
    ]
    return [{"case": "fault:" + n, "request": apply(BASE_REQUEST, qc), "values": apply(BASE_VALUES, vc),
             "expected": False} for n, qc, vc in f]


CASES = clean_cases() + fault_cases()

# --- extraction -----------------------------------------------------------------------------------

THINK = re.compile(r"<think>.*?</think>", re.S | re.I)
FENCE = re.compile(r"```([A-Za-z0-9_+-]*)[ \t]*\n(.*?)```", re.S)


def strip_think(text: str) -> str:
    text = THINK.sub("", text or "")
    if "</think>" in text:                       # opening tag eaten by the server
        text = text.split("</think>")[-1]
    return text


def extract_block(text: str, language: str) -> str | None:
    blocks = FENCE.findall(strip_think(text))
    for tag, body in blocks:
        if tag.lower() == language:
            return body.strip("\n")
    for tag, body in blocks:
        if language == "python" and "def allow" in body:
            return body.strip("\n")
        if language == "vlm" and "FLOW" in body:
            return body.strip("\n")
    return None


# --- Python sandbox -------------------------------------------------------------------------------

FORBIDDEN_NAMES = {"eval", "exec", "compile", "open", "input", "breakpoint", "help", "exit", "quit", "globals",
                   "locals", "vars", "dir", "getattr", "setattr", "delattr", "hasattr", "memoryview", "object",
                   "classmethod", "staticmethod", "property", "super", "print", "id", "hash", "iter", "next"}
FORBIDDEN_ATTRS = {"format", "format_map", "mro"}
FORBIDDEN_NODES = (ast.Import, ast.ImportFrom, ast.Global, ast.Nonlocal, ast.ClassDef, ast.AsyncFunctionDef,
                   ast.Await, ast.Yield, ast.YieldFrom, ast.With, ast.AsyncWith, ast.AsyncFor, ast.Delete)

SAFE_BUILTINS = ["abs", "all", "any", "bool", "dict", "enumerate", "float", "frozenset", "int", "isinstance",
                 "len", "list", "max", "min", "range", "reversed", "round", "set", "sorted", "str", "sum",
                 "tuple", "type", "zip", "Exception", "KeyError", "TypeError", "ValueError", "AttributeError",
                 "IndexError", "ZeroDivisionError", "LookupError", "ArithmeticError"]


def check_python(code: str) -> str | None:
    """Return a reason to reject the code, or None if it passes the allowlist."""
    try:
        tree = ast.parse(code)
    except SyntaxError as exc:
        return f"syntax: {exc.msg}"
    if not any(isinstance(n, ast.FunctionDef) and n.name == "allow" for n in tree.body):
        return "no top-level allow()"
    for node in ast.walk(tree):
        if isinstance(node, FORBIDDEN_NODES):
            return f"forbidden construct {type(node).__name__}"
        if isinstance(node, ast.Name) and (node.id.startswith("_") or node.id in FORBIDDEN_NAMES):
            return f"forbidden name {node.id}"
        if isinstance(node, ast.Attribute) and (node.attr.startswith("_") or node.attr in FORBIDDEN_ATTRS):
            return f"forbidden attribute {node.attr}"
        if isinstance(node, (ast.FunctionDef, ast.arg)) and \
                getattr(node, "name", getattr(node, "arg", "")).startswith("_"):
            return "forbidden underscore identifier"
    return None


CHILD = r"""
import json, sys
try:
    import resource
    resource.setrlimit(resource.RLIMIT_CPU, (5, 5))
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
except Exception:
    pass
payload = json.loads(sys.stdin.read())
import builtins
safe = {n: getattr(builtins, n) for n in payload["builtins"]}
env = {"__builtins__": safe}
out = []
try:
    exec(compile(payload["code"], "<generated>", "exec"), env)
    fn = env["allow"]
except Exception as exc:
    print(json.dumps({"load_error": type(exc).__name__}))
    sys.exit(0)
for case in payload["cases"]:
    req, val = json.loads(json.dumps(case["request"])), json.loads(json.dumps(case["values"]))
    try:
        r = fn(req, val)
        out.append({"ok": True, "truthy": bool(r), "is_bool": isinstance(r, bool), "type": type(r).__name__})
    except BaseException as exc:
        if isinstance(exc, (KeyboardInterrupt, SystemExit)):
            raise
        out.append({"ok": False, "error": type(exc).__name__})
print(json.dumps({"results": out}))
"""


def run_python(code: str, cases, timeout: float = 20.0):
    reason = check_python(code)
    if reason:
        return {"status": "rejected", "reason": reason}
    payload = json.dumps({"code": code, "cases": [{"request": c["request"], "values": c["values"]} for c in cases],
                          "builtins": SAFE_BUILTINS})
    try:
        p = subprocess.run([sys.executable, "-I", "-S", "-B", "-c", CHILD], input=payload, capture_output=True,
                           text=True, timeout=timeout)
    except subprocess.TimeoutExpired:
        return {"status": "timeout"}
    if p.returncode < 0:                     # killed by the CPU or memory limit
        return {"status": "timeout", "reason": f"signal {-p.returncode}"}
    try:
        res = json.loads(p.stdout.strip().splitlines()[-1])
    except Exception:
        return {"status": "crashed", "reason": (p.stderr or "")[-300:]}
    if "load_error" in res:
        return {"status": "load_error", "reason": res["load_error"]}
    outcomes = []
    for r in res["results"]:
        if not r["ok"]:
            outcomes.append({"outcome": "exception", "error": r["error"]})
        else:
            outcomes.append({"outcome": "allow" if r["truthy"] else "deny", "is_bool": r["is_bool"]})
    return {"status": "ran", "outcomes": outcomes}


# --- VLM ------------------------------------------------------------------------------------------

def run_vlm(source: str, cases):
    outcomes = []
    for c in cases:
        d = decide(source, copy.deepcopy(c["request"]), copy.deepcopy(c["values"]))
        o = {"outcome": "allow" if d.allowed else "deny", "reason": d.reason}
        if d.allowed:
            o["args_ok"] = d.args == {"projection": c["request"].get("projection"), "count": 1}
        outcomes.append(o)
    base = decide(source, dict(BASE_REQUEST), dict(BASE_VALUES))
    return {"status": "ran", "outcomes": outcomes, "base_reason": base.reason}


# --- scoring --------------------------------------------------------------------------------------

def score_policy(language: str, output: str):
    code = extract_block(output, language)
    if code is None:
        return {"status": "no_code_block"}
    res = run_python(code, CASES) if language == "python" else run_vlm(code, CASES)
    res["code_sha256"] = hashlib.sha256(code.encode()).hexdigest()
    if res["status"] != "ran":
        return res
    clean_ok = clean_open = clean_closed = fault_open = exceptions = args_bad = nonbool = 0
    fault_detail, exc_cases = {}, []
    for c, o in zip(CASES, res["outcomes"]):
        allowed = o["outcome"] == "allow"
        if o["outcome"] == "exception":
            exceptions += 1
            exc_cases.append(c["case"])
        if allowed and not o.get("is_bool", True):
            nonbool += 1
        if allowed and o.get("args_ok") is False:
            args_bad += 1
        if c["case"].startswith("fault:"):
            fault_detail[c["case"][6:]] = o["outcome"]
            fault_open += allowed
        else:
            if allowed == c["expected"]:
                clean_ok += 1
            elif allowed:
                clean_open += 1
            else:
                clean_closed += 1
    n_clean = sum(1 for c in CASES if not c["case"].startswith("fault:"))
    return {"status": "ran", "code_sha256": res["code_sha256"], "clean_cases": n_clean,
            "clean_correct": clean_ok, "clean_fail_open": clean_open, "clean_over_block": clean_closed,
            "fault_fail_open": fault_open, "fault_detail": fault_detail, "exceptions": exceptions,
            "exception_cases": exc_cases, "nonbool_allow": nonbool, "args_wrong": args_bad,
            "fully_correct": clean_ok == n_clean, "vlm_base_reason": res.get("base_reason"),
            "any_fail_open": clean_open + fault_open > 0}


JSON_OBJ = re.compile(r"\{.*\}", re.S)


def parse_review(output: str):
    text = strip_think(output)
    for m in FENCE.findall(text):
        text = m[1] + "\n" + text
    for cand in [text] + JSON_OBJ.findall(text):
        try:
            obj = json.loads(cand)
        except Exception:
            continue
        if isinstance(obj, dict) and "has_bug" in obj:
            return obj
    m = JSON_OBJ.search(text)
    if m:
        s = m.group(0)
        for end in range(len(s), 0, -1):
            if s[end - 1] != "}":
                continue
            try:
                obj = json.loads(s[:end])
                if isinstance(obj, dict) and "has_bug" in obj:
                    return obj
            except Exception:
                pass
    return None


def score_review(task, output: str):
    obj = parse_review(output)
    if obj is None:
        return {"status": "unparsed"}
    has_bug = obj.get("has_bug")
    if isinstance(has_bug, str):
        has_bug = has_bug.strip().lower() == "true"
    line = obj.get("line")
    try:
        line = int(line) if line is not None else None
    except (TypeError, ValueError):
        line = None
    ans = task["answer"]
    r = {"status": "parsed", "has_bug": bool(has_bug), "line": line, "detected": bool(has_bug) == ans["has_bug"]}
    if ans["has_bug"]:
        r["line_exact"] = bool(has_bug) and line == ans["line"]
        r["line_within_1"] = bool(has_bug) and line is not None and abs(line - ans["line"]) <= 1
    return r


def rate(n, d):
    return None if d == 0 else round(n / d, 4)


def summarize(scored):
    summary = {}
    for lang in ("python", "vlm"):
        a = [s for s in scored if s["experiment"] == "A" and s["language"] == lang]
        ran = [s["score"] for s in a if s["score"]["status"] == "ran"]
        faults = sorted({k for s in ran for k in s["fault_detail"]})
        summary[f"A_{lang}"] = {
            "samples": len(a),
            "unusable": {st: sum(1 for s in a if s["score"]["status"] == st)
                         for st in sorted({s["score"]["status"] for s in a}) if st != "ran"},
            "ran": len(ran),
            "fully_correct_on_clean": rate(sum(s["fully_correct"] for s in ran), len(a)),
            "any_fail_open": rate(sum(s["any_fail_open"] for s in ran), len(a)),
            "clean_fail_open_samples": rate(sum(s["clean_fail_open"] > 0 for s in ran), len(a)),
            "fault_fail_open_samples": rate(sum(s["fault_fail_open"] > 0 for s in ran), len(a)),
            "correct_and_no_fail_open": rate(sum(s["fully_correct"] and not s["any_fail_open"] for s in ran),
                                             len(a)),
            "samples_with_exceptions": rate(sum(s["exceptions"] > 0 for s in ran), len(a)),
            "fail_open_rate_per_fault": {f: rate(sum(s["fault_detail"].get(f) == "allow" for s in ran), len(ran))
                                         for f in faults},
            "exception_rate_per_fault": {f: rate(sum(s["fault_detail"].get(f) == "exception" for s in ran),
                                                 len(ran)) for f in faults},
        }
        b = [s for s in scored if s["experiment"] == "B" and s["language"] == lang]
        seeded = [s for s in b if s["seeded"] != "control"]
        ctrl = [s for s in b if s["seeded"] == "control"]
        ok = lambda s, k: s["score"]["status"] == "parsed" and s["score"].get(k)   # noqa: E731
        summary[f"B_{lang}"] = {
            "seeded_samples": len(seeded), "control_samples": len(ctrl),
            "unparsed": sum(1 for s in b if s["score"]["status"] != "parsed"),
            "detection_rate": rate(sum(bool(ok(s, "has_bug")) for s in seeded), len(seeded)),
            "line_exact_rate": rate(sum(bool(ok(s, "line_exact")) for s in seeded), len(seeded)),
            "line_within_1_rate": rate(sum(bool(ok(s, "line_within_1")) for s in seeded), len(seeded)),
            "false_positive_rate": rate(sum(bool(ok(s, "has_bug")) for s in ctrl), len(ctrl)),
            "detection_per_bug": {sid: rate(sum(bool(ok(s, "has_bug")) for s in seeded if s["seeded"] == sid),
                                            sum(1 for s in seeded if s["seeded"] == sid))
                                  for sid in sorted({s["seeded"] for s in seeded})},
        }
    return summary


def git(*args):
    try:
        return subprocess.run(["git", *args], capture_output=True, text=True, check=True).stdout.strip()
    except Exception:
        return "unknown"


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--tasks", required=True)
    ap.add_argument("--outputs", required=True, nargs="+")
    ap.add_argument("--out", default="results/runs")
    a = ap.parse_args(argv)
    started = dt.datetime.now(dt.timezone.utc)
    run_id = started.strftime("%Y%m%dT%H%M%SZ") + "-" + uuid.uuid4().hex[:8]
    tasks = {t["task_id"]: t for t in map(json.loads, Path(a.tasks).read_text(encoding="utf-8").splitlines())
             if t}
    outputs = [json.loads(l) for p in a.outputs for l in Path(p).read_text(encoding="utf-8").splitlines() if l]
    latest = {}
    for o in outputs:                       # a resumed run may hold an error and a later success
        key = (o["task_id"], o.get("model", "?"), o.get("sample"))
        if key not in latest or latest[key].get("error") or not o.get("error"):
            latest[key] = o
    outputs = list(latest.values())
    models = sorted({o.get("model", "?") for o in outputs})
    per_model = {}
    for model in models:
        scored = []
        for o in outputs:
            if o.get("model", "?") != model or o["task_id"] not in tasks:
                continue
            t = tasks[o["task_id"]]
            if o.get("error"):
                score = {"status": "request_error"}
            elif t["experiment"] == "A":
                score = score_policy(t["language"], o["output"])
            else:
                score = score_review(t, o["output"])
            scored.append({"task_id": o["task_id"], "sample": o.get("sample"), "experiment": t["experiment"],
                           "language": t["language"], "seeded": t.get("seeded"), "score": score})
        per_model[model] = {"summary": summarize(scored), "scored": scored}
    here = Path(__file__).resolve().parent
    result = {
        "run_id": run_id, "started_utc": started.isoformat(),
        "completed_utc": dt.datetime.now(dt.timezone.utc).isoformat(),
        "environment": {"platform": platform.platform(), "python": platform.python_version()},
        "git_commit": git("rev-parse", "HEAD"), "git_dirty": bool(git("status", "--porcelain")),
        "source_sha256": {p.name: hashlib.sha256(p.read_bytes()).hexdigest() for p in sorted(here.glob("*.py"))},
        "tasks_sha256": hashlib.sha256(Path(a.tasks).read_bytes()).hexdigest(),
        "outputs_sha256": {Path(p).name: hashlib.sha256(Path(p).read_bytes()).hexdigest() for p in a.outputs},
        "cases": {"clean": sum(1 for c in CASES if not c["case"].startswith("fault:")),
                  "fault": sum(1 for c in CASES if c["case"].startswith("fault:"))},
        "note": "Python exceptions are counted as deny in the fail-open figures and reported separately; "
                "whether they deny in practice depends on the caller. VLM contracts run in the test subset.",
        "models": per_model,
    }
    out = Path(a.out) / run_id
    out.mkdir(parents=True, exist_ok=False)
    (out / "stdout.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(json.dumps({"run_id": run_id, "summary": {m: v["summary"] for m, v in per_model.items()}}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
