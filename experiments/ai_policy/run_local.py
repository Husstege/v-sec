"""Send the AI policy tasks to a local model through an OpenAI-compatible endpoint.

Works with Ollama (http://localhost:11434/v1), LM Studio (http://localhost:1234/v1),
llama.cpp server (http://localhost:8080/v1) and vLLM. Standard library only.

  python -B -m experiments.ai_policy.run_local --tasks tasks.jsonl --out outputs.jsonl \
      --endpoint http://localhost:11434/v1 --model <model> --samples 20

Each line of the output file holds one answer:
  {task_id, model, sample, temperature, seed, output, finish_reason, served_model, elapsed_s, error}
Re-running with the same --out skips (task_id, model, sample) pairs that already succeeded,
so an interrupted run can be resumed.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path


def chat(endpoint, model, prompt, temperature, seed, max_tokens, timeout, api_key):
    body = {"model": model, "messages": [{"role": "user", "content": prompt}], "temperature": temperature,
            "seed": seed, "max_tokens": max_tokens, "stream": False}
    headers = {"Content-Type": "application/json"}
    if api_key:
        headers["Authorization"] = "Bearer " + api_key
    req = urllib.request.Request(endpoint.rstrip("/") + "/chat/completions", data=json.dumps(body).encode(),
                                 headers=headers, method="POST")
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        data = json.loads(resp.read().decode("utf-8"))
    choice = data["choices"][0]
    return choice["message"].get("content") or "", choice.get("finish_reason"), data.get("model")


def main(argv=None):
    ap = argparse.ArgumentParser()
    ap.add_argument("--tasks", required=True)
    ap.add_argument("--out", required=True)
    ap.add_argument("--endpoint", default="http://localhost:11434/v1")
    ap.add_argument("--model", required=True)
    ap.add_argument("--samples", type=int, default=20)
    ap.add_argument("--temperature", type=float, default=0.7)
    ap.add_argument("--seed", type=int, default=20261205)
    ap.add_argument("--max-tokens", type=int, default=4096)
    ap.add_argument("--timeout", type=float, default=600)
    ap.add_argument("--experiment", choices=["A", "B"], help="run only experiment A or B")
    a = ap.parse_args(argv)
    api_key = os.environ.get("LOCAL_LLM_API_KEY", "")
    tasks = [json.loads(l) for l in Path(a.tasks).read_text(encoding="utf-8").splitlines() if l]
    if a.experiment:
        tasks = [t for t in tasks if t["experiment"] == a.experiment]
    out = Path(a.out)
    done = set()
    if out.exists():
        for l in out.read_text(encoding="utf-8").splitlines():
            if l:
                r = json.loads(l)
                if not r.get("error"):
                    done.add((r["task_id"], r["model"], r["sample"]))
    todo = [(t, s) for s in range(a.samples) for t in tasks if (t["task_id"], a.model, s) not in done]
    print(f"{len(todo)} requests to send ({len(done)} already done)", file=sys.stderr)
    with out.open("a", encoding="utf-8") as fh:
        for i, (t, s) in enumerate(todo, 1):
            seed = a.seed + s
            rec = {"task_id": t["task_id"], "model": a.model, "sample": s, "temperature": a.temperature,
                   "seed": seed, "endpoint": a.endpoint}
            t0 = time.monotonic()
            for attempt in range(3):
                try:
                    text, finish, served = chat(a.endpoint, a.model, t["prompt"], a.temperature, seed,
                                                a.max_tokens, a.timeout, api_key)
                    rec.update(output=text, finish_reason=finish, served_model=served, error=None)
                    break
                except (urllib.error.URLError, TimeoutError, ConnectionError, KeyError, ValueError) as exc:
                    rec.update(output="", error=f"{type(exc).__name__}: {exc}")
                    time.sleep(2 * (attempt + 1))
            rec["elapsed_s"] = round(time.monotonic() - t0, 2)
            fh.write(json.dumps(rec, ensure_ascii=False) + "\n")
            fh.flush()
            print(f"[{i}/{len(todo)}] {t['task_id']} sample {s}: "
                  f"{'ERROR ' + rec['error'] if rec['error'] else 'ok'} ({rec['elapsed_s']}s)", file=sys.stderr)
    return 0


if __name__ == "__main__":
    sys.exit(main())
