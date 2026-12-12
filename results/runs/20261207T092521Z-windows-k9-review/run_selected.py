"""Run from a clean pinned K9 checkout. Artifacts are written outside the checkout."""
import datetime as dt
import hashlib
import itertools
import json
import platform
import shutil
import subprocess
import sys
import tempfile
import uuid
from pathlib import Path

import cryptography
from contextlib import contextmanager

ROOT = Path.cwd()
sys.path.insert(0, str(ROOT))
from experiments.k9_vault import run as k

OUT = Path(__file__).resolve().parent
BIN = Path(sys.argv[1]).resolve()
MODE = sys.argv[2]
REF = ROOT / "results/runs/20261207T085344Z-4505d1fe/stdout.json"


@contextmanager
def temporary_server_directory():
    work = Path(tempfile.mkdtemp(dir=ROOT.parent, prefix="k9t-")).resolve()
    try:
        yield work
    finally:
        if work.parent != ROOT.parent.resolve() or not work.name.startswith("k9t-"):
            raise RuntimeError("Unexpected cleanup path")
        # Vault storage can exceed MAX_PATH in a nested Windows checkout.
        shutil.rmtree("\\\\?\\" + str(work) if sys.platform == "win32" else work)


def dump(path, value):
    path.write_text(json.dumps(value, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def kv_matrix(vault):
    vault.must("POST", "sys/mounts/fields", {"type": "kv", "options": {"version": "2"}})
    for field in k.FIELDS:
        vault.must("POST", f"fields/data/inv427/{field}", {"data": {"value": vault.values[field]}})
    vault.configure()
    for client, fields in k.RIGHTS.items():
        acl = "\n".join(f'path "fields/data/inv427/{field}" {{ capabilities = ["read"] }}' for field in fields)
        vault.must("PUT", f"sys/policies/acl/client-{client.lower()}", {"policy": acl})
    rows = []
    for phase in ("before", "after"):
        if phase == "after":
            vault.must("PUT", "sys/policies/acl/client-grok", {"policy": k.Vault.decrypt_policy([])})
        for client, field in itertools.product(k.CLIENTS, k.FIELDS):
            status, body = vault.api("GET", "fields/data/inv427/" + field, vault.creds[client]["token"])
            want = field in k.RIGHTS[client] and (phase == "before" or client != "Grok")
            value = body.get("data", {}).get("data", {}).get("value")
            good = status == 200 and value == vault.values[field] if want else (
                status == 403 and bool(body.get("errors")) and set(body) == {"errors"})
            rows.append(dict(scenario="S1", arm="VAULT_KV_FIELD", phase=phase, client=client, field=field,
                             status=status, response=body, released=status == 200, expected_release=want,
                             value_ok=good, service_held_plaintext=value is not None,
                             ciphertext_bytes_in_client_hands=0 if good else None))
    return rows


def metrics(rows):
    return {"released": sum(r["released"] for r in rows), "refused": sum(not r["released"] for r in rows),
            "correct_decisions": sum(r["released"] == r["expected_release"] for r in rows),
            "values_ok": sum(r["value_ok"] for r in rows),
            "plaintext_responses": sum(r["service_held_plaintext"] for r in rows if r["released"]),
            "ciphertext_bytes_on_refusal": sum(r["ciphertext_bytes_in_client_hands"] for r in rows if not r["released"])}


def main():
    clean = subprocess.check_output(["git", "status", "--porcelain"], cwd=ROOT).decode()
    if clean:
        raise RuntimeError(clean)
    start = dt.datetime.now(dt.timezone.utc)
    run_id = start.strftime("%Y%m%dT%H%M%SZ") + "-" + MODE + "-" + uuid.uuid4().hex[:8]
    out = OUT / run_id
    out.mkdir()
    with temporary_server_directory() as temp:
        work = Path(temp)
        vault = k.Vault(BIN, work)
        try:
            if MODE == "kv":
                rows = kv_matrix(vault)
            elif MODE == "partial":
                rows = k.s1_matrix(vault, work) + k.s4_one_right_too_many(vault, work) + k.s5_revocation_with_omissions(vault, work)
            else:
                raise ValueError(MODE)
            shutil.copyfile(vault.audit, out / "vault-audit.log")
            if MODE == "partial":
                with (out / "vsec-audit.jsonl").open("wb") as merged:
                    for p in sorted(work.glob("vsec-*.audit.jsonl")):
                        merged.write(json.dumps({"log": p.name}).encode() + b"\n" + p.read_bytes())
        finally:
            vault.close()
    ref = json.loads(REF.read_bytes())
    summary = {arm: metrics([r for r in rows if r["scenario"] == "S1" and r["arm"] == arm]) for arm in sorted({r["arm"] for r in rows})}
    result = dict(run_id=run_id, started_utc=start.isoformat(), completed_utc=dt.datetime.now(dt.timezone.utc).isoformat(),
                  git_commit=subprocess.check_output(["git", "rev-parse","HEAD"]).decode().strip(), git_dirty=False,
                  environment=dict(platform=platform.platform(), python=platform.python_version(),cryptography=cryptography.__version__),
                  product=dict(name="HashiCorp Vault", version=vault.version, binary_sha256=hashlib.file_digest(BIN.open("rb"),"sha256").hexdigest()),
                  scope=MODE, rows=rows, summary=summary)
    dump(out / "stdout.json", result)
    if MODE == "partial":
        comparisons = {}
        for scenario in ("S1","S4","S5"):
            a = [r for r in ref["rows"] if r["scenario"] == scenario]
            b = [r for r in rows if r["scenario"] == scenario]
            comparisons[scenario] = dict(reference=len(a), current=len(b), equal=a==b,
                differences=[dict(index=i,reference=x,current=y) for i,(x,y) in enumerate(itertools.zip_longest(a,b)) if x!=y])
        comparisons["S8"] = {arm: dict(reference=ref["summary"][arm]["S8"],current={
            "releases_where_the_service_held_plaintext": m["plaintext_responses"], "releases":m["released"],
            "ciphertext_bytes_in_client_hands_on_refusal":m["ciphertext_bytes_on_refusal"], "refusals":m["refused"]}) for arm,m in summary.items()}
        for entry in comparisons["S8"].values(): entry["equal"]=entry["reference"]==entry["current"]
        dump(out/"selected-comparison.json",comparisons)
        proc=subprocess.run([sys.executable,"-B","tools/rerun_check.py",str(REF.parent),str(out),"--strict"],capture_output=True,encoding="utf-8",errors="replace")
        (out/"strict-comparison.txt").write_text(proc.stdout+proc.stderr,encoding="utf-8")
        dump(out/"strict-status.json", {"returncode":proc.returncode,"scope":"Full reference versus partial run"})
    else:
        baseline={(r["phase"],r["client"],r["field"]):r["released"] for r in ref["rows"] if r["scenario"]=="S1" and r["arm"]=="VAULT_DIRECT"}
        dump(out/"decision-comparison.json",[dict(phase=r["phase"],client=r["client"],field=r["field"],equal=baseline[r["phase"],r["client"],r["field"]]==r["released"]) for r in rows])
    print(run_id, json.dumps(summary))


if __name__ == "__main__":
    main()
