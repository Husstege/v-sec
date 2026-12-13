"""One foreground gateway over a private stdio channel. Python standard library only."""
import hashlib
import json
import platform
import sys
from pathlib import Path

MAX = 32768


def send(data):
    payload = json.dumps(data, ensure_ascii=True, separators=(",", ":"), allow_nan=False)
    if len(payload) >= MAX:
        raise ValueError("message size")
    print(payload, flush=True)


def read():
    line = sys.stdin.buffer.readline(MAX + 1)
    if not line.endswith(b"\n") or len(line) > MAX:
        raise ValueError("frame")
    return json.loads(line)


def call(route, requests):
    send({"route": route, "items": requests})
    return read()


def process(batch):
    requests = [item["request"] for item in batch]
    votes = {r: call(r, requests) for r in ("left", "right")}
    outgoing = []
    decisions = []
    for i, item in enumerate(batch):
        # The harness selects these synthetic fault controls. The adapter has no test flags.
        case = item["case"]
        proof = {r: votes[r][i]["proof"] for r in votes if votes[r][i]["proof"]}
        decisions.append({r: votes[r][i]["vote"] for r in votes})
        if case == "missing-role":
            proof.pop("right")
        if case == "wrong-role":
            proof["right"] = proof["left"]
        request = dict(requests[i], proof=proof)
        if case == "changed-after-signing":
            request["task"] = dict(request["task"], customer="00000428")
        outgoing.append(request)
    replies = call("source", outgoing)
    send({"route": "deliver", "items": replies, "decisions": decisions})


if __name__ == "__main__":
    send({"platform": platform.system(), "python": platform.python_version(),
          "sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest()})
    while True:
        batch = read()
        if batch is None:
            break
        if not isinstance(batch, list) or not 1 <= len(batch) <= 2:
            raise ValueError("batch")
        process(batch)
