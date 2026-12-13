# V-SEC | E55 Finance and Sales, Windows review kit 1.1

**V-SEC by Emil Husstege** · [v-sec.nl](https://v-sec.nl) · Private preflight. This kit is awaiting protocol review. Do not start a reportable physical run until the protocol and these exact sources are publicly committed.

## What this tests

Two employees sign requests for synthetic customer 00000427. Two separate software roles hold key shares. Each permitted field requires both shares. One person operating two physical keys can play all four parts. This does not separate people or machines.

| Key | Employee | Permitted fields | Also unlocks |
|---|---|---|---|
| A | Finance | Outstanding balance and IBAN | Role A |
| B | Sales | Name and phone | Role B |

All other columns are in a sealed remainder without a release route. A customer number can be inferred from its storage position. See [the draft protocol and design decisions](PROTOCOL.md).

## Start with the simulation

Use Windows 11 x64, Python 3.12 x64 with pip and .NET 8 SDK. Download the kit, check its published SHA-256, then extract into a new, short, writable folder on a local disk. Keep all other files outside this folder. Allow at least 25 GB free for both full runs and temporary copies. First setup installs six hash-pinned packages from PyPI. Set E55_PY to a complete Python executable path if needed. E55_WHEELS can name an offline wheel folder.

Run **1-Simulation.cmd**. No keys are needed. Choose a workload.

- **V04** uses the separately supplied TelNova v0.4 customer table. Paste its file path when prompted. Keep it outside the kit folder. Expected SHA-256 is 2f756f940ff9ea17e0374d6d1698b0c2878fa565867a206a358365458fa036a7. This is the only input eligible for the physical arm.
- **FULL** generates 6,200,000 inert placeholder records locally.
- **QUICK** checks installation with 512 placeholder records.

Use a new folder for an independent repetition. v0.3 is not accepted. The customer table is synthetic but includes realistic names and locations. Never contact anyone or send these data to live systems.

## Register your own keys

No account with V-SEC is needed. Use two external FIDO2 keys with ES256, user verification, increasing signature counters and Windows WebAuthn PRF support (hmac-secret). Label the keys A and B. Configure a FIDO2 PIN on each before starting. On a new YubiKey use Yubico Authenticator, select Passkeys and follow [Yubico's PIN instructions](https://docs.yubico.com/software/yubikey/tools/authenticator/auth-guide/fido2.html). If a PIN already exists, keep it. Do not guess or reset it.

After a successful V04 simulation, run **2-YubiKeys.cmd**. Paste the path to the same table. The physical run always creates a fresh encrypted store. Choose the external security key in Windows. Enter the PIN only in Windows and touch the key when requested. Cancel if unsure. No automatic fallback is allowed.

1. Type START when ready. Insert only A to register role A and confirm its PRF operation. Then do the same for B. Wait for the writer to finish and exit.
2. Follow the prompts to register A again for Finance and B again for Sales. Role credentials belong to roles.vsec.test and employee credentials to approve.vsec.test. Credentials are fresh per run. The kit discourages resident credentials, does not reset or change a PIN, and requests no device attestation. Device counters can increase.
3. Before the tasks, the kit checks the copy. Follow the single-key prompts A then B. For cold readback, unlock A and B separately again.
4. Sign three Sales tasks with B and then three Finance tasks with A. Check each employee, customer, fields and recipient fingerprint against the separate expected value. Type YES only for a matching test. Each allowed request requires two extra role unlocks, A then B. Return to the specified employee key for the final signature.
5. Repeat the single-key and cold checks as prompted. Windows may show multiple dialogs. No dialog is intentionally cancelled.

| Step | Sales | Finance | Expected |
|---|---|---|---|
| Mixed negative test | Name, balance, IBAN | Balance, name, phone | Full refusal at count 199 |
| Own fields | Name, phone | Balance, IBAN | Two fields, count 200 |
| Over limit | Name | Balance | Attempt 201 refused |

Each signed task expires after five minutes. Expected totals are six signed requests, two releases, twelve refusals and sixteen direct role denials. This is a boundary test on one day, with preloaded counters. The test stays on one Windows account with a shared trusted SQLite database. Role secrets exist together in the trusted provisioner and writer. The running host and operating system are trusted. A copy test does not simulate a live server takeover.

## Check the evidence

**A successful measurement ZIP intentionally enables disclosure of four synthetic values.** It contains the two disposable recipient private keys, eight wrapped shares, four encrypted blocks, task signatures, public credentials, timings and process identifiers. It must never be used with private inputs. Share only a reviewed ZIP from results / workload / mode and its .sha256. Never send the whole directory. No role secret, PIN or PRF output belongs in the report.

Use **3-Verify.cmd** from a trusted copy, paste the ZIP path and, for V04, the pinned table path. The verifier checks the six signatures, task binding, outcomes and counts. It independently derives the four field keys, authenticates the blocks and matches the four values to the input without printing them. The original run also checks the blocks at the reported offsets against local segment hashes. Without those segments a third party cannot verify inclusion by the hashes alone. The approval signatures do not attest the store, the audit counts, the physical device or the execution.

C1 scans the kit copy for exact secret encodings before the evidence is exported. It does not test every possible recovery method. C2/C3 each stage one internal test contribution, check the normal two-role delivery gate releases nothing, and test 15 blocks with the missing share set to zero. C4 checks 15 blocks after fresh unlocks. C5 tests changes to each authenticated envelope. The count of 31 million applies to the writer's full readback, not to the single-key negative sample.

Only Windows x64 wheels are pinned. The writer reopens the files and verifies every block. Reads can be served by the Windows cache. The writer_active_readback count is part of that same pass. The writer DLL digest identifies the local build, not source provenance or cross-platform equivalence. Deterministic compilation is requested with a mapped build path. Reproduce the build with the same Windows SDK and compare hashes separately.

Code is Apache-2.0. Documentation is CC BY 4.0. The embedded E53 ZIP pins reused Python modules. Use the three top-level E55 launchers only.
