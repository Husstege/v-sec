# E55 • Finance and Sales at full scale, public protocol 1.1 (draft)

V-SEC by Emil Husstege · https://v-sec.nl · draft of 12 December 2026

**Status: draft.** This text becomes the protocol only when it is committed to the public repository together with the kit that implements it, before any run that is to count. Kit changes are made by Codex; the dataset, this protocol and the independent check are by Claude; the publication decision and the physical trial are Emil's. Protocol 1.0 and its four software runs stay as they are (E55 in the private register).

## What changes from 1.0

1. **Public input.** The full input is TelNova v0.4 (below), which anyone may download. v0.3 stays unchanged as the private research basis and is no longer an input of this protocol.
2. **Role secrets under the security keys.** In 1.0 both role secrets were kept under DPAPI of one Windows account, so a copy of the data folder together with that account's envelopes opened every block. In 1.1 each role secret is wrapped with the WebAuthn PRF of its own registration, as in E49 and E51. No DPAPI fallback.
3. **A copy test.** A full copy of everything on disk must open nothing without the keys.
4. **Third-party verification of the release.** The report holds enough for anyone to recompute the released values from the public data, instead of trusting the program's word.

## Inputs

- **TelNova v0.4 customer table**, `telnova_customers_v04.parquet`, SHA-256 `2f756f940ff9ea17e0374d6d1698b0c2878fa565867a206a358365458fa036a7`, 6,200,000 customers with consecutive ids 00000001 to 06200000 and 58 columns. It is v0.3 with five columns changed deterministically by `make_v04.py`; every other value is equal. BSN, IBAN and IMEI fail validation, phone numbers carry a TEST marker and e-mail uses reserved domains only (see `TELNOVA_V04.md`). Anyone can confirm this with `check_v04.py`.
- **Generated FULL and QUICK** stay available as separate workloads with inert placeholders. Report the input on every run; never mix inputs.

## Storage

As in 1.0: per customer five AES-256-GCM blocks of fixed size (48, 56, 168, 48 and 704 bytes), one per active field (outstanding balance, IBAN, name, phone) and one sealed remainder with the other 54 columns in schema order. Each block has its own key: HKDF-SHA256 over the XOR of the two roles' HMAC-SHA256 contributions for that block's unit name, with the unit name as associated data. No clear index. Record position reveals the customer number and the count. The phone field of v0.4 is at most 17 bytes and the remainder at most 674 bytes; any overflow stops the run.

All 31,000,000 blocks are read back and authenticated after writing, as in 1.0.

## Role secrets

- Role A and role B each have a random 32-byte secret. Each is wrapped with AES-256-GCM under a key from the PRF of its own registration on `roles.vsec.test`: role A under key A, role B under key B. The associated data binds store id, role and credential id. Only the wrapped form is ever written to disk.
- Employee approvals use separate registrations on `approve.vsec.test`. A role registration must not approve a task, and an approval registration must not unwrap a role secret.
- The kit states exactly where the unwrapped secrets exist during provisioning (the writer needs the per-block keys) and when they leave memory. No secret goes through arguments, environment or files.
- A role process starts only after its own key has unwrapped its secret with user verification. Preferably, as in E51, each role opens its secret in a one-time process per release that exits before the release decision. If the kit keeps roles running instead, it must say so, and what removing a key does then is measured, not assumed.

## The trial

Unchanged from 1.0: Finance (A) may receive outstanding balance and IBAN, Sales (B) may receive name and phone. Counters start at 199 artificial reservations on the Amsterdam calendar day. Test B first, then A. Customer 00000427 only. Each employee signs three tasks, each valid for five minutes.

| Test | Sales B | Finance A | Required outcome |
|---|---|---|---|
| Mixed | Name, balance, IBAN | Balance, name, phone | Entire request denied, usage stays 199 |
| Own fields | Name, phone | Balance, IBAN | Both correct values, four shares, usage reaches 200 |
| Over limit | Name | Balance | Fresh signature refused at 201 |

Before each valid release, try the other employee, another recipient and another customer with the original approval. Refuse all three. Refuse replay after each release. For mixed and all three changes, also require both roles to refuse directly. Require exactly two releases, twelve broker denials with zero shares and zero field bytes, sixteen separate role denials, six valid assertions, unchanged usage for the other employee and normal exit of all role processes. Any discrepancy fails. Cancellation or an incomplete run is not a pass.

## Timing (new, observation without a pass criterion)

For each of the two valid releases, record in milliseconds: the Windows prompt for the employee's approval (until the assertion returns), the opening of each role (PRF prompt and unwrapping), the role decisions, the unwrapping by the recipient and the decryption of the blocks. Report them as they are, including the time a person takes at a prompt. They do not decide PASS. They answer how long one release takes in practice, not whether it is fast enough for a given workplace.

## Copy test (new)

Run after provisioning and again after the trial, by a separate observer process that never receives a key or a PRF output:

| Test | Input for the observer | Required |
|---|---|---|
| C1 | Everything the kit wrote: data segments, store manifest, wrapped role secrets, control files, counter database, logs, and the whole kit folder | 0 of 31,000,000 blocks open, so 0 readable field values; 0 hits for the role secrets and for the 15 control keys (raw, hex, base64). Report what stays visible: file names, segment sizes, the record count, and through position the customer number |
| C2 | As C1, plus key A only (in hardware: only key A inserted) | role B does not start; 0 shares; 0 blocks open |
| C3 | As C1, plus key B only | role A does not start; 0 shares; 0 blocks open |
| C4 | Cold restart with both keys: a new process receives only paths | both roles start; the 15 control decryptions pass |
| C5 | A changed byte in each wrapped secret (ciphertext, nonce, salt, credential id, store id) | that role does not start |

C1 measures what a thief of the disk gets. It does not measure an attacker who runs code while the roles are open (see Limits).

## Public verification package (new)

The report must let anyone check the two releases without trusting the program:

- for each valid release: the recipient's private test key (a fresh X25519 key used for this run only), both wrapped contributions and their associated data;
- the unit names, the store id and the SHA-256 of every segment;
- the byte offset of each released block, and the block itself.

A third party then unwraps the two contributions, derives the block key, decrypts the published block, and compares the value with record 00000427 in the public v0.4 table. They can also confirm that the same contributions open no other block. The recipient keys are test keys; publishing them after the run discloses nothing beyond the two released synthetic values. Segments may be published in full as an open challenge; that is Emil's decision, not a condition of PASS.

## Limits

One PC, one Windows account and a trusted shared SQLite counter; the roles do not count the budget themselves. The writer sees all plaintext and both secrets during provisioning. While a role is open, code running as that user can read its memory; the copy test covers a stolen disk, not a live compromise. Record positions reveal customer numbers and the count. This tests the daily boundary for one customer, not a full shift. Changing an employee in a request does not test presenting the wrong physical key at a Windows prompt. No hardware attestation, no proof of memory erasure, distinct people or resistance to local administrators. Independent replication is still open.

The evidence contains no private keys except the per-run recipient test keys above, no PINs and no PRF outputs. Preserve failures and identify the input, mode, source version and run id.

## Open points for Codex before this becomes 1.1

1. How the writer gets the per-block keys without the two secrets reaching disk, and how long they stay in memory.
2. One-time role processes (E51) or long-running roles, and what C2 and C3 look like in each.
3. Whether role and approver registrations share physical keys (A for role A and Finance, B for role B and Sales), and the order of Windows prompts that follows.
4. The report fields for the public verification package and for the timing observation.
5. The new input hash in `store.py`, `trial.py`, `README.md` and `FILES.sha256`.


# E55 v1.1 • design decisions for review

12 December 2026. Private preflight. This amendment accompanies the draft from efd0eaf. It is not a public preregistration. The published protocol must explicitly accept or revise these choices before the physical trial.

1. Provision once in a spawned Python worker. It generates two new independent role secrets in RAM, wraps each with its own roles.vsec.test credential and passes the two raw secrets only to the .NET writer on its anonymous stdin pipe. The writer streams the records, authenticates every block from disk, compares every input batch and exits. Provisioning ends before observation. The provisioner, writer and their operating system are trusted. Timing and exit establish a lifetime boundary, not memory erasure. No DPAPI or test-key fallback. No logging of unwrapped secrets or PRF results. Paging, crash dumps, backups and malware are outside this test.
2. Use a new worker per role for each allowed task. It rechecks the signed request and SQLite reservation before unwrapping. Stage only wrapped contributions, wait for both workers to exit and recheck expiry before delivery. A failed operation can consume a reservation. The employee and the recipient are simulated within the test coordinator. A compromised coordinator or active worker is outside the disk-copy claim.
3. Two physical devices, four separate credentials. A is Finance and role A. B is Sales and role B. Require presence and verification. Use an exclusion list on each second registration. No attestation. Test employees B then A. Prompts name the required key at each step. Only the test data and approved tasks are in scope.
4. C1 uses a separate keyless process over a copy of the kit tree including the encrypted store, wrapped roles, metadata and local counter database. It receives SHA-256 commitments and short nonsecret matching hints to check for 17 exact values in raw, hex and standard padded base64. It never receives PRF outputs, a key or the input dataset. Report bytes, files and hits. A copy of the kit is not a forensic disk image or an OS isolation boundary. The original source must be outside the kit tree. Public test fixtures are known plaintext.
5. C2/C3 each supply just one registered test credential to the start gate and check that a missing peer blocks delivery. C4 reopens both in fresh processes and tests 15 control blocks in a dedicated verifier. C5 flips one byte per envelope field, including salt bound into the authenticated metadata. Repeat checks before the tasks and before export. Physical insertion is operator-reported. Simulation uses in-memory software devices instead of paths to hardware. Counts of blocks opened without both keys are gate outcomes, not 31 million attempted decryptions. Report enumerated coverage and control decryptions separately.
6. Only after the second copy test export two fresh recipient test private keys, signed requests, four blocks and eight authenticated wrapped contributions. This intentionally reveals four synthetic values. It cannot coexist with an unconditional zero-disclosure claim for a disk copy containing the export. Never run on private data. No claim that signatures authenticate the entire execution. The verifier checks the reconstructed four values against the hash-pinned input, optionally rehashing segments and checking exact byte offsets.
7. TelNova v0.4 is the full reference input. Keep generated and quick modes distinct. The marked phone string is not a check-digit test. A name or street could coincide with a real one. Do not contact anybody using these data.

The operational definitions in this amendment take precedence over the draft above. The workload label is telnova-v0.4. C1 reads the copied files. C2 through C5 run against those same copied artifacts in different, trusted processes that can use credentials. The copy scanner receives 68 matching hints over the anonymous input pipe (16-bit prefix bucket, encoded length, SHA-256), never the secret values. These hints are not exported. The test scans regular files in the local kit tree only, including the closed SQLite store and any prior evidence in that tree. It cannot cover arbitrary OS files or caches. Each single-key test stages one internal wrapped control share and delivers none through the two-role gate. C4 is a privileged check confined to three fixed rows. It is not a customer service endpoint. C5 authenticates the salt as well as deriving the wrapping key from its PRF result. Flips are exercised with the valid PRF result and altered authenticated metadata.

The after-copy precedes publication of the two test recipient private keys. An exported measurement ZIP can reconstruct the four synthetic fields deliberately. The writer_active_readback value is from the writer's readback pass, which may be cached. The local writer digest is descriptive. Compare DLL hashes only under a matched toolchain. Input values are compared independently by the ZIP verifier. A hash of a segment does not by itself prove a published block's inclusion. The verifier can check the original segment files if supplied. No physical run, data publication or live compromise test is implied by this review kit.
