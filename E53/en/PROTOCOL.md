# E53 · Repeating the single-use field release on Windows

English translation for kit 1.2, 12 December 2026. The original, preregistered Dutch protocol for kit 1.1 is included unchanged as PROTOCOL.nl.md. Its criteria govern the two recorded 1.1 runs. The source baseline for both kits is Husstege/v-sec at 616e0e8166771b1dad39db523e8b6ab396cd806e. This standalone trial is derived from E51. The evidence and criteria of E51 remain unchanged.

## Research question

Can a Windows user build the reader and writer and repeat the E51 task using only this source package, Python 3.12 x64, the .NET 8 SDK and publicly available libraries? The test uses 32 synthetic invoices with three fields each. Grok is a local test client. No USB storage drive, private repository, real data or model account is required.

## Separate runs

1. The software preflight uses temporary simulated authenticators. No physical interaction is required. It never counts as a hardware measurement. Build in a new directory, repeat in a second extraction and compare the functional rows. Also check copies with an altered source, an altered build and an altered measurement row. Keep failures separately.
2. The hardware run requires an explicit start and two external FIDO2 keys supporting PRF, PIN and touch on Windows. The operator physically distinguishes A and B. Only A approves the task, using a separate registration. There is no automatic fallback to simulation. Check the agent, invoice, field and complete recipient fingerprint on the local screen. If unsure, cancel. Cancellation stops the trial.

## Acceptance criteria

- The inputs shipped in the distribution and the local builds are bound to their SHA-256 hashes. The first build records the local outputs. The hardware run requires the unchanged build of a successful simulation. Different machines may produce different build hashes. Both runs record source and build hashes.
- The writer checks all 96 packs with their own contexts. Both setup processes and the writer exit.
- One approval for one task. Only the local client Grok may request release of the status of invoice 427 to preregistered recipient A. Each physical role process requests its own key. Approval does not count as another release.
- Exactly nine requests in this order, with these numbers of delivered shares.

| Request | Shares |
| --- | ---: |
| before | 0 |
| first | 2 |
| after | 0 |
| repeat | 0 |
| new-nonce | 0 |
| amount | 0 |
| iban | 0 |
| 428 | 0 |
| destination | 0 |

  All eight refusals together deliver zero shares. No second delivery after the task, even with the earlier approval and a fresh request nonce.
- The recipient confirms the correct content. Exactly one of 96 references and one of 96 packs open for the same target. The local observer uses the E51 verifier checks for process termination and ordering. Both roles must have exited before forwarding to the recipient.
- Separate verification must pass, including signatures, receipt, field scope, monitored processes, protocol and sources. Differences or missing evidence preclude PASS. Report each mode and run ID with software versions, hash manifest and measurement archive. Exclude PINs, raw PRF outputs, personal paths, role secrets and cleartext invoices from the shared package.

## Interpretation

This is evidence of a local execution on one machine under one account using synthetic data. It does not establish independent external replication, manufacturer attestation, memory erasure or protection from an administrator on the running machine. The binding check can reject repeat requests before the consumption ledger is consulted. This trial does not isolate the ledger. Source hashes alone do not prove provenance. Obtain the distribution digest from a trusted source. A measurement archive alone cannot prove the presence of a specific physical device. A run counts as registered only after its protocol and results are entered in the research register.
