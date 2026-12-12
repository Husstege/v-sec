# External AI review, task B: audit the evidence

You are reviewing **V-SEC (Verified Security) by Emil Husstege**, a research prototype. You did not build it. Your job is to check whether the project's claims say more than its data shows.

## Files in the zip

- `EVIDENCE.md`: the evidence register. Review rows **E33 to E41**. Earlier rows are context only.
- `evidence/claims.json`: ties phrases in a row to values in raw output (`run`, `file`, `path`, `value`). `tools/evidence_check.py` checks those ties.
- `docs/*PROTOCOL*.md`: the protocols, each written before its measurement code, with the expectations fixed beforehand.
- `results/runs/<run>/`: raw output per run (`stdout.json`, a `manifest.json`, logs). Folders named `external-*` are runs done elsewhere by another AI agent and archived as received.
- The code that produced each run: `experiments/k9_vault/`, `experiments/k9b_opentdf/`, `experiments/approval_binding/`, `experiments/vlm_gate/`, `experiments/datalense_copy/`, `vsec-core-fixes/`, and the original DataLense files in `vsec-core-snapshot/VSEC-DATALENCE/`.

The Git history is not in the zip, so you cannot check from the zip that a protocol was committed before its code; each row names the commits. Say so where it matters instead of assuming either way.

## What to check, for each of E33 to E41

1. **Numbers.** Does every figure in the row follow from the raw output? Recompute what you can from `stdout.json` and the other files, not only from `claims.json`. Report any figure you get differently.
2. **Wording.** Is any sentence stronger than the data? Look for generalisations from one synthetic invoice, one product version or one machine; "refused" where the data only shows "not released"; causal claims where only a difference was measured.
3. **Protocol.** Does the run do what its protocol says? Are all expectations in the output, unchanged, and counted honestly? Are deviations recorded? Is any expectation written so loosely that it could not fail?
4. **Method.** Could the result come from the test harness rather than the system under test? Is a comparison fair to the other arm (OpenTDF, Vault, the original DataLense writer)? Is an attacker given less or more than the stated attacker model?
5. **Status.** Rows marked "Registered, not yet [M]" (E36 to E38) rest on archives checked but not rerun. Is that status, and the text, careful enough?
6. **Missing limits.** Name any limit a careful reader would expect in the row and does not find.

## How to report

One table per row:

| Claim (quoted) | Verdict | Evidence (file and path) | Suggested wording |
|---|---|---|---|

Verdict is one of: **supported**, **overstated**, **unsupported**, **cannot check from the zip**.

Rules:

- Quote the claim exactly. Give the file and JSON path or line for every verdict other than "supported".
- If you recompute a number, show how.
- Do not pad. A row with no problems can say so in one line.
- End with the three most consequential problems across all rows, and for each the smallest change to the text or the smallest extra measurement that would resolve it.
