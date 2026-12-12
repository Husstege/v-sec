from __future__ import annotations

import json


class SystemUnderTest:
    """Interface every baseline and adapter implements."""

    code = "?"
    description = ""

    def prepare(self, dataset, meter) -> None:
        raise NotImplementedError

    def query(self, q: dict, meter):
        raise NotImplementedError


def answer_from_records(q: dict, records) -> object:
    """Reference semantics shared by all systems; records is an iterable of dicts."""
    if q["kind"] in ("point", "miss"):
        for r in records:
            if r["id"] == q["id"]:
                return r
        return None
    if q["kind"] == "count":
        return sum(1 for r in records if r["regio"] == q["regio"])
    raise ValueError(q["kind"])


def parse_lines(blob: bytes):
    return [json.loads(line) for line in blob.splitlines() if line]


def response_size(result) -> int:
    return len(json.dumps(result, sort_keys=True).encode())
