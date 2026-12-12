# E53 · One approved invoice field on Windows

V-SEC by Emil Husstege · https://v-sec.nl

**English kit 1.2** for new trials. The [English hardware trial and simulation](../README.md#english-kit-12) both passed with kit 1.2. Verify those ZIPs with `3-Verify.cmd`. The [original E53 measurements](../README.md#original-measurement-files) remain the measured basis and require kit 1.1. Both trials used the same PC and operator. Independent replication remains open. The README inside the unchanged 1.2 ZIP predates this hardware run. See PROTOCOL.md for the criteria and PROTOCOL.nl.md for the original Dutch protocol.

The sample has 32 synthetic invoices and 96 encrypted field packs. The local test client is named Grok. No live model, USB storage drive, real data or private checkout is needed. The test creates temporary local processes. Use a standard Windows account.

## 1. Start with the simulation

1. Use Windows 11 x64, Python 3.12 x64 with pip and the .NET 8 SDK. Check the ZIP's SHA-256 against the published checksum. Extract the whole ZIP into a new short writable directory such as E53 in Documents. Run the scripts from the extracted directory. Leave the contents unchanged.
2. Double-click `1-Software.cmd`. The launcher looks for the Python launcher or python on PATH. You can set E53_PY to the full path of a suitable python.exe. Administrator rights are unnecessary. On the first run, pip installs four hash-pinned wheels from PyPI into .local. The two .NET utilities build locally without a NuGet package source. No key or PIN is needed. Allow a few minutes.
3. Look for `E53 PASS simulation` and exit code 0. Find the measurement ZIP and SHA-256 in `metingen/simulation`. Save any failure for diagnosis. If installation stops midway, use a fresh extraction. Use this same successful installation for the optional hardware run.

## 2. Optional physical trial

Use two separate external FIDO2 test keys with PRF, user verification and increasing counters. Set their PINs beforehand. This trial makes new test registrations. It does not reset a key or change its PIN. The operator identifies A and B. Windows dialogs follow the language of your operating system.

1. Insert A only. Have B ready. Start `2-YubiKeys.cmd`. The launcher first checks the simulation and local build. Type START only when prompted.
2. Register and wrap each role as prompted, first A and then B. Only the requested key should be connected. Enter a PIN solely in the Windows security dialog.
3. Insert A again for the approver. Read the task. Confirm only a single release of the status of invoice 427 for Grok to recipient A. Compare the entire recipient fingerprint to the expected fingerprint displayed separately. If correct, type YES in capitals, press Enter and confirm on the key. If unsure, cancel to stop the trial.
4. Confirm role A, then role B. Remove B when prompted. The remaining checks are automatic. A single task approval involves several Windows interactions.
5. Expect `E53 PASS hardware` and exit code 0. The output is in `metingen/hardware`. Only share a reviewed measurement ZIP and its checksum. It contains public key material, signature evidence, timestamps, process IDs, software versions and synthetic evidence. Signed authenticator data may include encrypted extension output. Never share your full working directory, PIN or secrets.

## 3. Verify an archive

Extract a fresh copy of the exact trusted distribution used for the run. Drag a measurement ZIP from outside the extracted folder onto `3-Verify.cmd`. Alternatively, in that folder run `python -I -S -B run.py verify "C:\evidence\run.zip"` with Python 3.12 x64. No physical keys or .NET build are needed for verification. The checker may install the same pinned wheels. It reads the ZIP without executing the code inside it. Check the VERIFIED mode, run ID and digest. Verification cannot independently attest to a physical device or the execution environment.

## Scope and licences

Hardware task approval uses ES256. Post-quantum hardware approval is outside this kit. See CHANGES.md. This research prototype is not certified for production. Software is covered by Apache-2.0 with LICENSE and NOTICE. Original documentation is CC BY 4.0 as stated in LICENSE-DOCS.md. Third-party dependencies retain their own terms.
