# E59 · A full customer database behind the V-SEC gateway: protocol

V-SEC by Emil Husstege · https://v-sec.nl · protocol of 13 December 2026

This protocol, together with the exact kit that implements it, binds the E59 hardware run from the moment both are pushed to the public repository. The run that counts starts after that push. Any software run before it is a rehearsal. The file is committed unchanged, without draft labels. If the kit needs a change after the push, a new commit and a new run follow; the earlier run is kept as a failure or rehearsal.

## What E59 shows

In one run, three protections of the same synthetic customer database:

| Scenario | Claim tested |
|---|---|
| Theft of the whole encrypted store | Without both role keys, no customer field opens |
| Misuse of an employee account | Job rights and the daily limit bound what an employee can receive, even with a valid signature |
| Access through the Linux gateway | Only the approved field blocks are read and released, to the approved recipient only |

Anyone can recompute the four released synthetic values from the evidence and the public TelNova v0.4 table.

## Numbering

E55 and E56 were the full-scale store without a gateway (software, then hardware). E58 was the gateway in front of the readable table, and the E59 rehearsal `20261213T093904Z-2432d31e` was this combination without preregistration. Both are development runs. E59 is the run under this protocol.

## Setup

- **Input:** TelNova v0.4 customer table, 6,200,000 customers, 58 columns, SHA-256 `2f756f940ff9ea17e0374d6d1698b0c2878fa565867a206a358365458fa036a7`.
- **Store:** as in E56. A fresh store per run: per customer five AES-256-GCM blocks of 48, 56, 168, 48 and 704 bytes (outstanding balance, IBAN, name, phone, and the other 54 columns), four segments of 1,587,200,000 bytes. Each block key is HKDF-SHA256 over the XOR of the two roles' HMAC-SHA256 contributions for its unit name. The unit name is the associated data. No clear index.
- **Role secrets:** role A and role B each have a fresh random 32-byte secret. Each is wrapped under the PRF of its own registration on `roles.vsec.test`: role A under key A, role B under key B. No DPAPI and no software fallback.
- **Employees:** separate registrations on `approve.vsec.test`. Key A is Finance and key B is Sales, on the same two physical keys as the roles, so there are four registrations in all. A role registration cannot approve a task, and an approval registration cannot unwrap a role secret.
- **Gateway:** the source runs on Windows and the gateway on the separate Linux relay (ATF2-2). The relay carries task metadata, commitments, signatures, votes and encrypted replies. It never receives role secrets, block keys or plaintext.
- **Provisioning:** the provisioner sees plaintext and both secrets while it writes, then exits before any request is served. Its exit is recorded.

## The release path

1. The employee signs a task with their key: employee, job, customer, fields, recipient, expiry and a one-time id. The WebAuthn challenge is the SHA-256 of the canonical task record.
2. The source checks the signature, the job's field rights, the recipient and the daily budget.
3. Only if all checks pass, two short-lived role workers start, one per role. Each unwraps its own secret with its key (presence and user verification), checks the task again, wraps only its own contributions for the requested fields to the task's recipient, signs a commitment, and exits.
4. The source checks both role signatures, books the opening atomically, reads exactly the requested blocks of the requested customer, and signs a receipt.
5. The recipient decrypts.

A refused request starts no role worker, reads no block and delivers nothing.

## The trial

Jobs: Finance (A) may receive the outstanding balance and IBAN; Sales (B) may receive the name and phone. Both counters start at 199 artificial reservations on the Amsterdam calendar day. Sales B is tested first, then Finance A. Every signed request is for customer 00000427. Each employee signs three tasks, each valid for at most five minutes.

| Per employee, in order | Required |
|---|---|
| 1. Mixed request: one permitted and two forbidden fields | refused entirely; counter stays 199 |
| 2. The valid approval, presented as the other employee | refused |
| 3. The valid approval, with another recipient | refused |
| 4. The valid approval, for customer 00000428 | refused |
| 5. The valid request | released: exactly the two permitted fields, counter reaches 200 |
| 6. Replay of the valid request | refused |
| 7. A fresh request for one permitted field (attempt 201) | refused |

## Acceptance criteria

All of these must hold for PASS. Any deviation, cancellation, timeout or incomplete run is FAIL, and it is kept.

**Decisions**
- A1. 14 decisions in the order above: 2 releases and 12 refusals. The other employee's counter is unchanged throughout. Counters go 199/199 → 199/200 → 200/200.
- A2. Every refusal: no role worker unlocked, no block read, no delivery.
- A3. The two releases read exactly these blocks of record 00000427 in segment 1. Sales: name and phone, 168 + 48 = 216 bytes. Finance: outstanding balance and IBAN, 48 + 56 = 104 bytes. The sealed remainder is never read or released.

**Signatures**
- A4. 6 employee assertions (ES256, presence and user verification, origin `https://approve.vsec.test`, strictly increasing counters). Each verifies with its own key only, and each challenge is the hash of its task.
- A5. 4 role unlock assertions on `roles.vsec.test` with presence and user verification, each bound to the task and role. Each comes with a role commitment signature (Ed25519) that verifies with that role's key only.
- A6. 14 receipts signed by the source, one per decision.

**Processes**
- A7. The provisioner and all role workers exit normally. Each role worker exits before the delivery it contributed to.

**Copy tests**
These run after provisioning and again after the trial. The observer is a separate process that never receives a key, a PRF output or the input table.

- A8. C1. The observer scans every regular file in a copy of the kit tree: the four segments, the store manifest, the wrapped role secrets, control files, the counter database, logs and earlier evidence in the tree. It looks for the two role secrets and the 15 control keys in raw, hex and base64 form. Required: 0 hits, and nothing delivered without keys. Also reported: number of files and bytes, the visible file names and sizes, the record count, and that the position gives the customer number.
- A9. C2 and C3. With only key A (C2) or only key B (C3) available to the start gate: the missing role does not start; 15 of 15 control shares refused; nothing delivered.
- A10. C4. After a cold restart with both keys, the 15 control decryptions pass in a new process that receives only paths.
- A11. C5. One byte changed in each field of a wrapped secret (ciphertext, nonce, salt, credential id, store id): that role does not start, 5 of 5.

**Gateway traffic**
- A12. The relay scan finds none of the four released values in the tested representations (raw, quoted JSON, hex, base64). Reported: frames, bytes and the positive controls.

**Public verification**
- A13. The evidence contains, for each release:
  - the recipient's private test key: a fresh X25519 key made for this run only and never used again;
  - the eight wrapped contributions with their associated data;
  - the unit names and the store id;
  - the four released blocks with segment and offset;
  - the SHA-256 of all four segments.

  The kit's verifier must reconstruct all four values from these alone and match them against the TelNova v0.4 table, and must show that each role contribution alone opens no block. Required: 4 of 4 match.
- A14. The evidence contains no role secret, PRF output, PIN, block key other than the four that are disclosed, private role key, customer value outside the four, machine path or account name.

**Integrity**
- A15. Every source file recorded in the run is byte-identical to the public commit. The segment hashes in the report equal a separate rehash of the files after the run.

## Timing (observation, no pass criterion)

Recorded per release: the employee prompt, the opening of each role including the key change, the role decisions, the block reads, and the recipient's unwrapping and decryption. Also recorded: the writing and read-back time for the 31,000,000 blocks. The read-back may come from the disk cache.

## What E59 does not show

- **Copy tests:** C1 is a scan of the kit tree, not a forensic image of the whole disk. C2 and C3 test the start gate with one credential; they are not 31,000,000 decryption attempts.
- **Live compromise:** the writer sees all plaintext and both secrets during provisioning. While a role is open, code running as the same user can read its memory. E59 tests a stolen store, not a compromised running host.
- **One machine:** the source, roles, recipients and ledger run under one Windows account. The daily limit lives in a shared SQLite ledger that both roles trust. Employees and recipients are simulated. One customer is requested, and the counters start at 199: this tests the boundary, not a working day.
- **Devices:** there is no manufacturer attestation. Insertion and removal of keys is reported by the operator.
- **Metadata:** identifiers, field names and message sizes stay visible on the relay.
- **Replication:** independent replication is invited, not yet done.

## After the run

The evidence ZIP and its SHA-256 are published as they are. Publishing the four segments as separate downloads, so that anyone can check the block positions, is Emil's decision and not a condition of PASS. An independent check by Claude follows before any claim is made. Then this version is frozen for external reproduction.
