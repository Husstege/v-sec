# V-SEC | E59 · TelNova behind a Linux gateway

V-SEC by Emil Husstege · https://v-sec.nl

This English research kit provisions a new encrypted copy of all 6,200,000 synthetic TelNova v0.4 customers, then exercises the access path for **one** customer, 00000427. Two colleagues are simulated by one operator. Keep every real customer file outside the lab. Read E59_PROTOCOL.md first.

## Start here

Use a Windows 11 x64 PC with Python 3.12 x64, pip, .NET 8 SDK, Windows OpenSSH and Git, plus a separate Linux host with Python 3.12 and SSH. Allow 20 GB free per full run including temporary space. Use a short writable path. For example, extract the candidate as C:\Lab\E59. For hardware use the E59 folder in a checkout of the exact public commit, preserving original line endings. Do not mix kit versions. Only the four top-level command files are E59 launchers. The dep subfolder holds the unchanged E55 1.1 dependency kit, including historical documentation.

1. Obtain the synthetic **telnova-v0.4-customers.parquet** separately. Leave it outside this kit. Its SHA-256 must be 2f756f940ff9ea17e0374d6d1698b0c2878fa565867a206a358365458fa036a7. You do not need the invoice files.
2. Use your own trusted SSH alias for the separate lab host. Confirm its host key independently and use a dedicated SSH identity that already works unattended. Do not put an SSH private key or personal files in the kit. From PowerShell in E59, after replacing the first two example values, run the following. Keep the same PowerShell window for subsequent commands.

```powershell
$env:E59_HOST = 'labuser@your-linux-host'
$env:E59_IDENTITY = 'C:\Keys\your-lab-ssh-key'
$env:E59_RELAY = (ssh -o StrictHostKeyChecking=yes -o BatchMode=yes -i $env:E59_IDENTITY $env:E59_HOST 'mktemp -d /tmp/vsec-gw2-XXXXXXXXXX').Trim() + '/relay.py'
if ($env:E59_RELAY -notmatch '^/tmp/vsec-gw2-[A-Za-z0-9]{10}/relay\.py$') { throw 'Check the Linux directory' }
scp -o StrictHostKeyChecking=yes -o BatchMode=yes -i $env:E59_IDENTITY .\relay.py "$($env:E59_HOST):$($env:E59_RELAY)"
if ($LASTEXITCODE) { throw 'Relay copy failed' }
.\0-Quick.cmd
```

Only relay.py goes to Linux. It runs in the foreground over SSH and opens no network listener. The Windows driver checks its reported hash and platform. This handshake is not host attestation. When you finish, remove your dedicated temporary directory on Linux.

3. **0-Quick.cmd** runs the 512-row smoke test without keys. **1-Simulation.cmd** asks for the customer file and runs the full software rehearsal. First use installs six hash-pinned wheels into dep/.local. For offline installation set E55_WHEELS to a folder containing those wheels. To select a Python executable set E59_PY. Windows uses the Amsterdam calendar day for the budget. Avoid crossing local midnight.
4. **2-YubiKeys.cmd** is for a later hardware run only. First confirm that the protocol and all kit files are publicly committed and record the publication time. Enter the full 40-character commit ID when asked. The launcher checks local Git blobs under E59. It cannot establish when or whether the commit was public. A local rehearsal never establishes [M].
5. **3-Verify.cmd** asks for a measurement ZIP and the original customer file. No keys are needed. To also compare the exact blocks and rehash all four local segments use the command below with your actual paths.

```powershell
.\3-Verify.cmd "C:\Lab\measurement.zip" "C:\Data\telnova-v0.4-customers.parquet" "C:\Lab\E59\results\RUN-ID\sealed\data"
```

## Register your own two keys during the run

Use two distinct external FIDO2 security keys with ES256, user verification and PRF (hmac-secret), each already configured with a PIN. Mark them A and B. No prior registration with V-SEC or company account is needed. The test requests fresh non-discoverable credentials. The two relying parties are roles.vsec.test and approve.vsec.test. No PIN change or key reset is requested. Enter your PIN **only in the Windows security dialog**. Do not type a PIN in the terminal or send it to anyone. Cancel if unsure. No deliberate cancellation is required.

- Start with only A inserted. Type START when ready. Register A for role A and confirm the PRF request on A. Repeat with B for role B. Wait for the full write and authenticated readback.
- The before-copy checks ask for A alone, then B alone, then A and B in sequence for the cold restart. Only insert the key named in each prompt.
- Register A as Finance and B as Sales. Sales B signs three synthetic test tasks first. Finance A follows. Compare the customer, job, fields and expected recipient fingerprint. Type YES only if the displayed test matches. Even mixed and over-limit tasks are intentionally signed to test refusal. On a permitted task follow the role prompts A then B. Return to the employee key for the final request. Each task expires after five minutes.
- The after-copy checks repeat A, B, A, B. Wait for PASS or FAIL and exit code. Keep failed attempts. Do not reuse the run folder.

## What to check

Expect 14 decisions, two releases and twelve refusals. Sales receives name and phone (216 logical encrypted bytes) and Finance receives balance and IBAN (104). Each starts at 199 simulated reservations. Each reaches 200 once. No declined request may start a service role, read a field block or deliver data. Separate control tests read other slots, including the 54-column remainder. The role and employee registrations are distinct but use the same two devices.

Results appear in results/RUN-ID.zip with a SHA-256 file. Only share the measurement ZIP after review. It deliberately contains two **disposable private recipient test keys** to recompute the four synthetic values, eight wrapped contributions, four encrypted blocks, commitments and public assertions. Do not share the working directory. During verification no code from a measurement ZIP is executed. A1–A15 include runtime observations, local file hashes and a separate publication check. Offline verification alone cannot prove the device model, actual process isolation, absence of every leak, physical disk reads or public preregistration.

C1 covers regular files of the extracted kit, including older results present, with their names and sizes. It excludes the separate input table, installed system, memory and disk slack. The simulated cold worker also needs its in-memory simulated devices. The hardware cold worker starts with paths only. The original source table remains readable wherever you keep it. The operator, provisioning process, ledger and Windows host are trusted. Metadata stays visible in the relay.

See dep/LICENSE, dep/LICENSE-DOCS.md and dep/NOTICE for the bundled dependency. Review the project licence and attribution before distribution.
