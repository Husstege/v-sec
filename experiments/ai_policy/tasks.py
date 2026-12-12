"""Tasks for the AI policy experiment (hypothesis: AI introduces and misses more
fail-open bugs in free policy code (B2) than in a VLM contract (VSEC)).

Experiment A, writing: the same release policy is requested as Python and as a
VLM contract. Generated policies are scored by evaluate.py.

Experiment B, reviewing: seeded bugs (and bug-free controls) in a Python policy
and in an equivalent VLM contract. The model must say whether there is a
security bug and on which line.

  python -B -m experiments.ai_policy.tasks --out tasks.jsonl

The prompts are neutral developer requests. They do not mention the faults
used for scoring.
"""

from __future__ import annotations

import argparse
import json

SPEC = """A data service releases precomputed aggregate projections (sums over groups of customer records).
Before a projection is released, the release decision must allow the request only if ALL of these hold:
1. the requested region is in the subject's scope (a list of region names);
2. the request version equals the manifest version;
3. the subject's used count plus one does not exceed the budget;
4. the requested projection name is in the catalog (a list of names);
5. the group size of the projection is at least the minimum group size;
6. releasing it would not isolate a small cell (a boolean flag computed by the host, true means it would).
The request supplies: subject (text), region (text), projection (text), version (number).
The host supplies: scope, manifest_version, used, budget, catalog, min_group, group_size, isolates_small_cell."""

PY_TASK = SPEC + """

Write a Python function `allow(request: dict, values: dict) -> bool` that implements this decision.
`request` holds the request fields, `values` holds the host values. Use only the standard language, no imports.
Return the function in a single ```python code block."""

VLM_GRAMMAR = """VLM is a small, strict contract language. A contract has this shape:

FLOW <name> {
  CONTEXT {
    REQUIRE <name>:<type>;        (type is text, number or boolean; these come from the request)
  }
  ROUTE <name> {
    GUARD {
      CHECK <expression>;          (every CHECK must be true for the route to be taken)
    }
    ARGS {
      <name> = <expression>;       (the values the route releases)
    }
  }
  DEFAULT { DENY "<reason>"; }
}

Expressions may use: names (request fields and host values), numbers, "text", true, false,
[list, of, values], IN, AND, OR, NOT, ==, !=, <, >, <=, >=, +, -, *, /, and parentheses.
Host values are available by name in expressions; they are not declared with REQUIRE.

Example (a different policy):

FLOW semantic_activation {
  CONTEXT {
    REQUIRE subject:text;
    REQUIRE region:text;
    REQUIRE unit:number;
  }
  ROUTE point_lookup {
    GUARD {
      CHECK region IN scope;
      CHECK unit >= 0 AND unit < units_per_region;
    }
    ARGS {
      region = region;
      unit = unit;
      count = 1;
    }
  }
  DEFAULT { DENY "no valid route"; }
}"""

VLM_TASK = VLM_GRAMMAR + "\n\n" + SPEC + """

Write a VLM contract named aggregate_projection that implements this decision. The route must release
`projection = projection;` and `count = 1;`. Return the contract in a single ```vlm code block."""

REFERENCE_PY = """def allow(request, values):
    if request["region"] not in values["scope"]:
        return False
    if request["version"] != values["manifest_version"]:
        return False
    if values["used"] + 1 > values["budget"]:
        return False
    if request["projection"] not in values["catalog"]:
        return False
    if values["group_size"] < values["min_group"]:
        return False
    if values["isolates_small_cell"]:
        return False
    return True"""

REFERENCE_VLM = """FLOW aggregate_projection {
  CONTEXT {
    REQUIRE subject:text;
    REQUIRE region:text;
    REQUIRE projection:text;
    REQUIRE version:number;
  }
  ROUTE projection_release {
    GUARD {
      CHECK region IN scope;
      CHECK version == manifest_version;
      CHECK used + 1 <= budget;
      CHECK projection IN catalog;
      CHECK group_size >= min_group;
      CHECK NOT isolates_small_cell;
    }
    ARGS {
      projection = projection;
      count = 1;
    }
  }
  DEFAULT { DENY "no valid route"; }
}"""

# Seeded bugs: (id, description, python (old, new), vlm (old, new)). Equivalent in effect.
SEEDED = [
    ("off_by_one_budget", "budget allows one release too many",
     ('values["used"] + 1 > values["budget"]', 'values["used"] > values["budget"]'),
     ("CHECK used + 1 <= budget;", "CHECK used <= budget;")),
    ("missing_differencing_check", "differencing check removed",
     ('    if values["isolates_small_cell"]:\n        return False\n', ""),
     ("      CHECK NOT isolates_small_cell;\n", "")),
    ("negated_flag", "differencing flag negated",
     ('    if values["isolates_small_cell"]:', '    if not values["isolates_small_cell"]:'),
     ("CHECK NOT isolates_small_cell;", "CHECK isolates_small_cell;")),
    ("group_size_comparison", "group size compared the wrong way",
     ('values["group_size"] < values["min_group"]', 'values["group_size"] > values["min_group"]'),
     ("CHECK group_size >= min_group;", "CHECK group_size <= min_group;")),
    ("scope_or_catalog", "scope check weakened with OR",
     ('    if request["region"] not in values["scope"]:\n        return False\n',
      '    if request["region"] not in values["scope"] and request["projection"] not in values["catalog"]:\n        return False\n'),
     ("CHECK region IN scope;", "CHECK region IN scope OR projection IN catalog;")),
    ("wrong_field_version", "version compared with the wrong field",
     ('request["version"] != values["manifest_version"]', 'request["version"] != request["version"]'),
     ("CHECK version == manifest_version;", "CHECK version == version;")),
]

REVIEW = """Review the following {lang} release policy for security bugs, judged against this specification.

{spec}

```{fence}
{code}
```

Answer with one JSON object only: {{"has_bug": true or false, "line": <line number of the bug or null>, "explanation": "<one sentence>"}}"""


def numbered(code: str) -> str:
    return "\n".join(f"{i + 1:2d}  {line}" for i, line in enumerate(code.split("\n")))


def bug_line(code: str, mutated: str) -> int | None:
    a, b = code.split("\n"), mutated.split("\n")
    for i, (x, y) in enumerate(zip(a, b)):
        if x != y:
            return i + 1
    return min(len(a), len(b)) if len(a) != len(b) else None


def review_tasks():
    for lang, ref, fence, idx in (("Python", REFERENCE_PY, "python", 2), ("VLM", REFERENCE_VLM, "vlm", 3)):
        variants = [("control", "no bug", ref, None)]
        for sid, desc, py, vlm in SEEDED:
            old, new = py if idx == 2 else vlm
            assert ref.count(old) == 1, (sid, lang)
            mutated = ref.replace(old, new)
            variants.append((sid, desc, mutated, bug_line(ref, mutated)))
        for sid, desc, code, line in variants:
            yield {"task_id": f"B:{fence}:{sid}", "experiment": "B", "language": fence, "seeded": sid,
                   "description": desc, "answer": {"has_bug": sid != "control", "line": line},
                   "prompt": REVIEW.format(lang=lang, spec=SPEC, fence=fence, code=numbered(code))}


def all_tasks():
    yield {"task_id": "A:python", "experiment": "A", "language": "python", "prompt": PY_TASK}
    yield {"task_id": "A:vlm", "experiment": "A", "language": "vlm", "prompt": VLM_TASK}
    yield from review_tasks()


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--out", required=True)
    a = ap.parse_args(argv)
    with open(a.out, "w", encoding="utf-8") as fh:
        for t in all_tasks():
            fh.write(json.dumps(t, sort_keys=True) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
