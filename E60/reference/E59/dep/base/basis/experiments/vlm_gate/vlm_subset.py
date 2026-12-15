"""Minimal deterministic evaluator for a test subset of VLM.

This is NOT the VLM implementation from Emil Husstege's VLM development line.
It covers only what the VSEC gate experiment needs: FLOW, CONTEXT, REQUIRE,
ROUTE, GUARD, CHECK, ARGS, DEFAULT, DENY, IN, AND, OR, NOT, comparison and
arithmetic operators, and the types text, number and boolean.

Aligned with Emil Husstege's VLM (E22, 5 December 2026):
- number means an integer. A REQUIRE number value must be an int (not a bool,
  not a float such as 3.0 or 3.5); otherwise the request is denied, as the
  native VLM does with CONTEXT_TYPE_ERROR. Arithmetic and comparisons accept
  integers only.
- Decimal literals and division are not part of the language; a contract that
  contains them is invalid and every request is denied.
- A request field that the contract does not declare with REQUIRE is refused,
  as the native VLM does with CONTEXT_FIELDS_ERROR.

Rules enforced here:
- Any parse error, missing REQUIRE value, wrong type, unknown identifier,
  name collision or evaluation error results in DENY. Nothing is released.
- Routes are tried in order. ARGS are evaluated only after every CHECK of the
  route has evaluated to the boolean True.
- No side effects: evaluation reads the context and trusted bindings only.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass

TOKEN = re.compile(r'\s*(?:(\d+(?:\.\d+)?)|("(?:[^"\\]|\\.)*")|([A-Za-z_][A-Za-z0-9_]*)|(==|!=|<=|>=|[<>+\-*/(){}\[\];:=,]))')
KEYWORDS = {"FLOW", "CONTEXT", "REQUIRE", "ROUTE", "GUARD", "CHECK", "ARGS", "DEFAULT", "DENY",
            "IN", "AND", "OR", "NOT", "true", "false"}
TYPES = {"text": str, "number": int, "boolean": bool}


class VlmError(Exception):
    pass


@dataclass(frozen=True)
class Decision:
    allowed: bool
    route: str | None
    args: dict
    reason: str
    contract_sha256: str


def contract_hash(source: str) -> str:
    return hashlib.sha256(source.encode("utf-8")).hexdigest()


def tokenize(src: str) -> list[tuple[str, object]]:
    out, pos = [], 0
    while pos < len(src):
        if src[pos:].strip() == "":
            break
        m = TOKEN.match(src, pos)
        if not m or m.end() == pos:
            raise VlmError(f"invalid character at {pos}")
        num, string, ident, sym = m.groups()
        if num is not None:
            if "." in num:
                raise VlmError("decimal literals are not part of VLM")
            out.append(("num", int(num)))
        elif string is not None:
            out.append(("str", bytes(string[1:-1], "utf-8").decode("unicode_escape")))
        elif ident is not None:
            out.append(("kw", ident) if ident in KEYWORDS else ("id", ident))
        else:
            out.append(("sym", sym))
        pos = m.end()
    return out


class Parser:
    def __init__(self, src: str):
        self.t = tokenize(src)
        self.i = 0

    def peek(self, k=0):
        j = self.i + k
        return self.t[j] if j < len(self.t) else ("eof", None)

    def take(self, kind, value=None):
        tok = self.peek()
        if tok[0] != kind or (value is not None and tok[1] != value):
            raise VlmError(f"expected {value or kind}, got {tok[1]!r}")
        self.i += 1
        return tok[1]

    def at(self, kind, value=None):
        tok = self.peek()
        return tok[0] == kind and (value is None or tok[1] == value)

    def flow(self):
        self.take("kw", "FLOW")
        name = self.take("id")
        self.take("sym", "{")
        self.take("kw", "CONTEXT")
        self.take("sym", "{")
        requires = {}
        while self.at("kw", "REQUIRE"):
            self.take("kw", "REQUIRE")
            ident = self.take("id")
            self.take("sym", ":")
            typ = self.take("id")
            self.take("sym", ";")
            if typ not in TYPES or ident in requires:
                raise VlmError(f"bad REQUIRE {ident}:{typ}")
            requires[ident] = typ
        self.take("sym", "}")
        routes = []
        while self.at("kw", "ROUTE"):
            self.take("kw", "ROUTE")
            rname = self.take("id")
            self.take("sym", "{")
            self.take("kw", "GUARD")
            self.take("sym", "{")
            checks = []
            while self.at("kw", "CHECK"):
                self.take("kw", "CHECK")
                checks.append(self.expr())
                self.take("sym", ";")
            self.take("sym", "}")
            if not checks:
                raise VlmError(f"route {rname} has no CHECK")
            self.take("kw", "ARGS")
            self.take("sym", "{")
            args = []
            while self.at("id"):
                key = self.take("id")
                self.take("sym", "=")
                args.append((key, self.expr()))
                self.take("sym", ";")
            self.take("sym", "}")
            self.take("sym", "}")
            routes.append((rname, checks, args))
        self.take("kw", "DEFAULT")
        self.take("sym", "{")
        self.take("kw", "DENY")
        reason = self.take("str")
        self.take("sym", ";")
        self.take("sym", "}")
        self.take("sym", "}")
        if self.peek()[0] != "eof":
            raise VlmError("trailing input")
        return name, requires, routes, reason

    def expr(self):
        node = self.and_()
        while self.at("kw", "OR"):
            self.take("kw", "OR")
            node = ("or", node, self.and_())
        return node

    def and_(self):
        node = self.not_()
        while self.at("kw", "AND"):
            self.take("kw", "AND")
            node = ("and", node, self.not_())
        return node

    def not_(self):
        if self.at("kw", "NOT"):
            self.take("kw", "NOT")
            return ("not", self.not_())
        return self.cmp()

    def cmp(self):
        left = self.sum()
        if self.at("kw", "IN"):
            self.take("kw", "IN")
            return ("in", left, self.sum())
        tok = self.peek()
        if tok[0] == "sym" and tok[1] in ("==", "!=", "<", ">", "<=", ">="):
            self.i += 1
            return ("cmp", tok[1], left, self.sum())
        return left

    def sum(self):
        node = self.term()
        while self.peek()[0] == "sym" and self.peek()[1] in ("+", "-"):
            op = self.take("sym")
            node = ("arith", op, node, self.term())
        return node

    def term(self):
        node = self.atom()
        while self.peek()[0] == "sym" and self.peek()[1] in ("*", "/"):
            if self.peek()[1] == "/":
                raise VlmError("division is not part of VLM")
            op = self.take("sym")
            node = ("arith", op, node, self.atom())
        return node

    def atom(self):
        kind, val = self.peek()
        if kind in ("num", "str"):
            self.i += 1
            return ("lit", val)
        if kind == "kw" and val in ("true", "false"):
            self.i += 1
            return ("lit", val == "true")
        if kind == "id":
            self.i += 1
            return ("var", val)
        if self.at("sym", "("):
            self.take("sym", "(")
            node = self.expr()
            self.take("sym", ")")
            return node
        if self.at("sym", "["):
            self.take("sym", "[")
            items = []
            if not self.at("sym", "]"):
                items.append(self.expr())
                while self.at("sym", ","):
                    self.take("sym", ",")
                    items.append(self.expr())
            self.take("sym", "]")
            return ("list", items)
        raise VlmError(f"unexpected {val!r}")


def _num(v):
    if isinstance(v, bool) or not isinstance(v, int):
        raise VlmError("integer expected")
    return v


def evaluate_node(node, env):
    kind = node[0]
    if kind == "lit":
        return node[1]
    if kind == "var":
        if node[1] not in env:
            raise VlmError(f"unknown identifier {node[1]}")
        return env[node[1]]
    if kind == "list":
        return [evaluate_node(n, env) for n in node[1]]
    if kind in ("and", "or"):
        a = evaluate_node(node[1], env)
        b = evaluate_node(node[2], env)
        if not isinstance(a, bool) or not isinstance(b, bool):
            raise VlmError("boolean expected")
        return (a and b) if kind == "and" else (a or b)
    if kind == "not":
        a = evaluate_node(node[1], env)
        if not isinstance(a, bool):
            raise VlmError("boolean expected")
        return not a
    if kind == "in":
        a, coll = evaluate_node(node[1], env), evaluate_node(node[2], env)
        if not isinstance(coll, (list, tuple, frozenset, set)):
            raise VlmError("collection expected")
        return a in coll
    if kind == "cmp":
        op, a, b = node[1], evaluate_node(node[2], env), evaluate_node(node[3], env)
        if op in ("==", "!="):
            if type(a) is not type(b):
                raise VlmError("type mismatch")
            return (a == b) if op == "==" else (a != b)
        a, b = _num(a), _num(b)
        return {"<": a < b, ">": a > b, "<=": a <= b, ">=": a >= b}[op]
    if kind == "arith":
        op, a, b = node[1], _num(evaluate_node(node[2], env)), _num(evaluate_node(node[3], env))
        if op == "+":
            return a + b
        if op == "-":
            return a - b
        if op == "*":
            return a * b
        raise VlmError(f"bad operator {op}")
    raise VlmError(f"bad node {kind}")


def decide(source: str, context: dict, trusted: dict) -> Decision:
    """Evaluate a contract. Context comes from the request; trusted from the host."""
    digest = contract_hash(source)
    try:
        _, requires, routes, default_reason = Parser(source).flow()
        overlap = set(context) & set(trusted)
        if overlap:
            raise VlmError(f"context may not shadow trusted values: {sorted(overlap)}")
        undeclared = set(context) - set(requires)
        if undeclared:                       # as the native VLM: CONTEXT_FIELDS_ERROR
            return Decision(False, None, {}, f"undeclared context fields {sorted(undeclared)}", digest)
        env = dict(trusted)
        for ident, typ in requires.items():
            if ident not in context:
                return Decision(False, None, {}, f"REQUIRE {ident} missing", digest)
            value = context[ident]
            if typ == "number" and isinstance(value, bool) or not isinstance(value, TYPES[typ]):
                return Decision(False, None, {}, f"REQUIRE {ident} wrong type", digest)
            env[ident] = value
        for rname, checks, args in routes:
            if all(evaluate_node(c, env) is True for c in checks):
                return Decision(True, rname, {k: evaluate_node(e, env) for k, e in args}, "route", digest)
        return Decision(False, None, {}, default_reason, digest)
    except (VlmError, RecursionError, ArithmeticError, TypeError, ValueError) as exc:
        return Decision(False, None, {}, f"DENY {exc}", digest)
