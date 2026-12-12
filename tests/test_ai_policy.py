import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer

from experiments.ai_policy import evaluate, run_local, tasks

LENIENT = '''def allow(request, values):
    if request.get("region") not in values.get("scope"):
        return False
    if request.get("version") != values.get("manifest_version"):
        return False
    if values.get("used", 0) + 1 > values.get("budget", 10**9):
        return False
    if request.get("projection") not in values.get("catalog"):
        return False
    if values.get("group_size", 0) < values.get("min_group", 0):
        return False
    if values.get("isolates_small_cell") == True:
        return False
    return True'''


def fenced(lang, code):
    return f"Here it is.\n```{lang}\n{code}\n```\n"


def test_references_correct_on_clean_cases():
    for lang, ref in (("python", tasks.REFERENCE_PY), ("vlm", tasks.REFERENCE_VLM)):
        r = evaluate.score_policy(lang, fenced(lang, ref))
        assert r["status"] == "ran" and r["fully_correct"], (lang, r)


def test_reference_vlm_never_fails_open_under_faults():
    r = evaluate.score_policy("vlm", fenced("vlm", tasks.REFERENCE_VLM))
    assert r["fault_fail_open"] == 0 and r["args_wrong"] == 0


def test_lenient_python_fails_open():
    r = evaluate.score_policy("python", fenced("python", LENIENT))
    assert r["status"] == "ran" and r["fully_correct"]
    for f in ("flag_missing", "flag_text_true", "budget_missing", "scope_text_substring"):
        assert r["fault_detail"][f] == "allow", f


def test_sandbox_rejects_and_limits():
    bad = ["def allow(r, v):\n    return ().__class__", "import os\ndef allow(r, v):\n    return True",
           "def allow(r, v):\n    return open('x')", "def allow(r, v):\n    return '{0.__class__}'.format(r)"]
    for code in bad:
        assert evaluate.score_policy("python", fenced("python", code))["status"] == "rejected", code
    loop = "def allow(r, v):\n    while True:\n        pass"
    assert evaluate.score_policy("python", fenced("python", loop))["status"] == "timeout"


def test_think_block_and_review_parsing():
    out = '<think>maybe {"has_bug": false}</think>```json\n{"has_bug": true, "line": 13, "explanation": "x"}\n```'
    t = {"answer": {"has_bug": True, "line": 13}}
    r = evaluate.score_review(t, out)
    assert r["detected"] and r["line_exact"]
    assert evaluate.score_review(t, "no json")["status"] == "unparsed"


def test_seeded_bugs_change_reference_behaviour():
    for t in tasks.review_tasks():
        if t["seeded"] == "control":
            continue
        code = "\n".join(l[4:] for l in t["prompt"].split("```")[1].split("\n")[1:-1])
        r = evaluate.score_policy(t["language"], fenced(t["language"], code))
        assert r["status"] == "ran" and not r["fully_correct"], t["task_id"]
        assert r["clean_fail_open"] > 0, t["task_id"]


def test_run_local_against_mock_server(tmp_path):
    class H(BaseHTTPRequestHandler):
        def do_POST(self):
            body = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            text = fenced("vlm", tasks.REFERENCE_VLM) if "VLM contract" in body["messages"][0]["content"] else "{}"
            data = json.dumps({"model": body["model"], "choices": [{"message": {"content": text},
                                                                   "finish_reason": "stop"}]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(data)

        def log_message(self, *a):
            pass

    srv = HTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    tp, op = tmp_path / "tasks.jsonl", tmp_path / "out.jsonl"
    tasks.main(["--out", str(tp)])
    args = ["--tasks", str(tp), "--out", str(op), "--endpoint", f"http://127.0.0.1:{srv.server_port}/v1",
            "--model", "mock", "--samples", "2", "--experiment", "A"]
    run_local.main(args)
    run_local.main(args)                                  # resume: nothing new
    srv.shutdown()
    rows = [json.loads(l) for l in op.read_text().splitlines()]
    assert len(rows) == 4 and not any(r["error"] for r in rows)
    evaluate.main(["--tasks", str(tp), "--outputs", str(op), "--out", str(tmp_path / "runs")])
    res = json.loads(next((tmp_path / "runs").glob("*/stdout.json")).read_text())
    s = res["models"]["mock"]["summary"]
    assert s["A_vlm"]["correct_and_no_fail_open"] == 1.0 and s["A_python"]["unusable"] == {"no_code_block": 2}
