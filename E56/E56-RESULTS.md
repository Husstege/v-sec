# E56 · Finance and Sales at full scale, with the role secrets under two security keys

**V-SEC by Emil Husstege** · [v-sec.nl](https://v-sec.nl) · hardware run of 13 December 2026 · status **[M]**: measured under a protocol that was public before the run

## In short

A customer database of 6,200,000 synthetic customers (TelNova v0.4) was sealed field by field in 31,000,000 blocks. The two secrets that open those blocks were wrapped with the PRF of two physical FIDO2 security keys, one per role. Two employees, Finance and Sales, each approved three tasks for customer 00000427 with their own key.

- Each employee received only the two fields of their job, once: Finance the outstanding balance and IBAN, Sales the name and phone.
- Every other request was refused with zero key shares, even when the employee had signed it with a valid key: a request for fields outside the job, the same approval for another employee, another recipient or another customer, a replay, and attempt 201 after the daily limit of 200.
- A copy of everything the kit wrote, without the keys, gave no secret and released nothing. With one key only, nothing was released either.

Anyone can check the two releases: the evidence contains two disposable test recipient keys from which the four released values can be recomputed from the public TelNova v0.4 table.

## Numbering

| Number | What |
|---|---|
| E55 | The earlier software runs of the full-scale trial (kit 1.0, role secrets under Windows DPAPI) |
| **E56** | **This hardware run (kit 1.1, role secrets under the security keys)** |
| E57 | Planned: search by content with a keyed index |

## Preregistration

- The protocol and the exact kit were committed to this repository in commit `1daceb4aacde94b60f3cca1f3bfc1b9158cbb9f4`, pushed at **07:44:03 UTC**. The hardware run started at **07:46:46 UTC** (run id `20261213T074646Z-e771daf4`), **163 seconds later**. The push time comes from GitHub's own activity record.
- Kit ZIP `V-SEC-E55-1.1-review.zip`, SHA-256 `07ded5468bbfa34356485dd7a6d54b685b546c7a934913876af80c0790bf26cd`. Protocol `PROTOCOL.md`, SHA-256 `9fd21a5f904e79439fd6ba9d5e319e3aa5c605c8884b074ac026afa2bdf21b86`. The kit, the protocol and every source file recorded in the run are byte-identical to that commit.
- **A note on the protocol text.** The protocol file kept its earlier labels: it is headed "draft", it ends with open points, and its design amendment calls itself a private preflight. The binding act is the commit itself: `E55/README.md` in the same commit adopts this protocol and this kit as the specification of the physical trial, and states that the operational clarifications at the end of the protocol govern the implementation. The files were left unchanged so that they can be compared byte for byte with the frozen review version.
- Where the amendment deviates from the draft, the amendment applies. The main difference is in the copy tests (see Limits).

## Input

TelNova v0.4 customer table, 6,200,000 customers, 58 columns, SHA-256 `2f756f940ff9ea17e0374d6d1698b0c2878fa565867a206a358365458fa036a7`. All identifiers are unusable by design; names and addresses are realistic and synthetic. See the TelNova v0.4 release.

## Results

| Check | Result |
|---|---|
| Blocks written and read back | 31,000,000 (24,800,000 releasable fields, 6,200,000 sealed remainders), in four segments of 1,587,200,000 bytes |
| Approvals (WebAuthn, ES256, presence and user verification) | 6 of 6 valid |
| Releases | 2: Sales name and phone, Finance outstanding balance and IBAN, 4 key shares each |
| Refusals by the broker | 12 of 12, with 0 shares and 0 field bytes |
| Separate refusals by the roles | 16 of 16 |
| Daily counters | 199/199 → 199/200 → 200/200; attempt 201 refused for both |
| Role worker processes | 20, all exited normally |
| Simulation `20261212T230014Z-4edf3966` | the same 14 outcomes; only timings differ |

Every request per employee, in order: mixed fields (refused), the valid approval presented as the other employee, for another recipient and for another customer (each refused), the valid request (released), a replay (refused), and a fresh request at attempt 201 (refused).

**Copy tests**, before and after the trial:

| Test | Result |
|---|---|
| C1: a separate process without keys scans the copied kit tree (1,039 files, 12,757,912,783 bytes, including the four segments, the wrapped role secrets, the metadata and the counter database) for 68 patterns of the secrets and control keys | 0 hits; nothing delivered without keys |
| C2: only key A | 15 of 15 control shares refused; nothing delivered |
| C3: only key B | 15 of 15 control shares refused; nothing delivered |
| C4: cold restart with both keys | the 15 control decryptions pass |
| C5: one byte changed in each field of a wrapped secret (ciphertext, nonce, salt, credential id, store id) | 5 of 5 refused |

**Timing** (observed, no pass criterion; includes the time a person takes at a prompt and to change keys):

| Step | Sales | Finance |
|---|---:|---:|
| Employee approval prompt | 7.4 s | 8.3 s |
| Opening role A, with its key | 20.1 s | 14.7 s |
| Opening role B, with its key | 21.7 s | 17.1 s |
| Role decisions | under 30 ms | under 30 ms |
| Recipient unwrapping and decryption, per field | under 0.4 ms | under 0.4 ms |
| From approval prompt to delivery | 59.1 s | 49.9 s |

Writing all 31,000,000 blocks took 60.8 s and reading them back 34.3 s; the read-back may have come from the disk cache.

## Independent check

Claude (Anthropic) checked the evidence with its own code, without importing the trial code:

- recomputed all package and archive hashes and compared kit, protocol and sources with the public commit;
- verified the six WebAuthn signatures, each valid for its own key and refused by the other key, and their binding to employee, fields, customer, recipient and expiry;
- checked all 14 decisions, the 16 role refusals, the counters, the copy tests and the process exits;
- **reconstructed the four released values** from the two disclosed test recipient keys and the eight wrapped contributions, with their associated data, unit names and offsets, and found them equal to its own copy of TelNova v0.4. Either role contribution alone opened none of the four blocks.

## Limits

- **Copy tests.** C1 scans the files of the kit tree; it is not a forensic image of the whole disk and does not cover operating-system files, caches or memory. C2 and C3 test the delivery gate with one credential; they are not 31,000,000 decryption attempts. The draft protocol had asked for "0 of 31,000,000 blocks open"; the amendment defined these operational tests instead.
- **Segments.** That the four released blocks sit at their offsets in the original segment files was checked by the operator's script on the original files. The segments are not part of this evidence; publishing them allows anyone to check it.
- **Setup.** The writer sees all plaintext and both secrets during provisioning. While a role is open, code running as the same user could read its memory. This run tests a stolen disk, not a live compromise.
- **One machine.** One PC, one Windows account, a shared SQLite ledger that both roles trust, simulated employees and recipients, synthetic data, one customer for the signed requests, and the daily boundary rather than a full working day.
- **Devices.** No manufacturer attestation: the evidence cannot prove which physical device signed. The insertion and removal of keys is operator-reported.
- **Replication.** Independent replication by others is still open.

## Hashes

| Item | SHA-256 |
|---|---|
| Hardware evidence `20261213T074646Z-e771daf4.zip` | `524294df8bf070bc948886575ea1a852c7b8bbec75d4f5d0b7897825871e34a2` |
| Its `measurement.json` | `6704562f5f7714dd184126c9a95cda50bb6fe492a3b3e8b0936e309a6a8b400d` |
| Simulation evidence `20261212T230014Z-4edf3966.zip` | `968bbc68fffe3d721947bacb44138b8ae3fa1929ef9501f0fa34efb4a32a1890` |
| Its `measurement.json` | `dd4d7bffce85e70e992a1ca17f681aee5312a3aaab6ef1c842ba587ad31b9a32` |
| Kit ZIP | `07ded5468bbfa34356485dd7a6d54b685b546c7a934913876af80c0790bf26cd` |
| Protocol | `9fd21a5f904e79439fd6ba9d5e319e3aa5c605c8884b074ac026afa2bdf21b86` |
| Input, TelNova v0.4 customers | `2f756f940ff9ea17e0374d6d1698b0c2878fa565867a206a358365458fa036a7` |
| Segment 1 of the hardware store | `ebe6f668f4d828f44b3caf37812979c649943ee8f5f2fa894e704fdfa79e2a70` |
| Segment 2 | `083ca7e142cc368981e7ec2cbe11bcbc07338aacfc3e80637b70a4fc878bd050` |
| Segment 3 | `d6265ef7cc5005a76738d514be9865b867bffafc3d11084339cd2d5de49b7c15` |
| Segment 4 | `e5064317985cff227255e2baa5498fe3d7172a8c69f1f866861dd8727fbc77a4` |

Store id `a5ddbf1d5c73499b9fad05570e924d6d`. Writer DLL `c66ba3b8c8d910473c36c1fed31b3d2e80763c460ab76711dc3e8c06192174a6`, built with .NET SDK 8.0.428; a build with another SDK gives another DLL, so compare it only under the same toolchain.

## Check it yourself

1. Download TelNova v0.4 and check its SHA-256.
2. Run `3-Verify.cmd` from the kit on the evidence ZIP, giving the v0.4 customer table. It verifies the signatures and recomputes the four released values from the disclosed test keys.
3. If the segments are published, the four blocks can also be checked against them: the block at each recorded offset of segment 1 must equal the block in the evidence. The kit's verify step does not take the segments yet; the function `receipt55.verify` in the kit has that option.
4. To repeat the trial with your own two security keys, follow the kit's README. Your run creates its own store, keys and hashes.

The evidence contains two disposable test recipient private keys on purpose. They open the four released synthetic values and nothing else.
