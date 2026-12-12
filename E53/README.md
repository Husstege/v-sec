# E53 · One approved invoice field on Windows

V-SEC by Emil Husstege · https://v-sec.nl

| Goal | Use |
| --- | --- |
| Run or [verify a 1.2 trial](#english-kit-12) | [Kit 1.2](en/V-SEC-E53-Windows-1.2.zip) · [Instructions](en/README.md) · [English protocol](en/PROTOCOL.md) · [SHA-256](en/SHA256SUMS.txt) |
| Check the original 1.1 measurements | [Kit 1.1, Dutch](V-SEC-E53-Windows-1.1.zip) · [Original protocol](PROTOCOL.md) · [SHA-256](SHA256SUMS.txt) |

## Use your own keys

You do not need an account with V-SEC. The kit creates fresh test registrations on your own keys and runs the experiment on your PC. It does not upload your measurements or contact Grok. On first use, pip downloads dependencies and checks their hashes.

### What you need

- Two external FIDO2 security keys, each with a PIN already set. Both must support user verification and the WebAuthn PRF extension (`hmac-secret`) on Windows. If you use a YubiKey 5 Series or Security Key Series device, check the [FIDO capabilities of your model and firmware](https://docs.yubico.com/hardware/yubikey/yk-tech-manual/yk5-apps-fido.html).
- Windows 11 x64, Python 3.12 x64 with pip, and the .NET 8 SDK. A standard Windows account is sufficient.

### What happens to your keys

- A complete hardware run creates three test registrations. Key A represents role A and key B represents role B under `roles.vsec.test`. Key A also acts as the approver under `approve.vsec.test`. These names identify the local test. Each new run starts with fresh registrations.
- The kit requests non-resident credentials so the test normally uses no passkey slots. The [WebAuthn setting](https://www.w3.org/TR/webauthn-3/#dom-residentkeyrequirement-discouraged) expresses a preference. The kit does not reset your keys, change their PINs or delete existing passkeys.
- The script tells you which key to insert. Windows may ask for a PIN and a touch several times. **Enter your PIN only in the Windows security dialog.** A key’s signature counter may advance during the run.

### Run locally with English kit 1.2

1. Download [kit 1.2](en/V-SEC-E53-Windows-1.2.zip) and compare the ZIP’s SHA-256 with [SHA256SUMS.txt](en/SHA256SUMS.txt). Extract it into a new, short, writable folder.
2. Run `1-Software.cmd` without keys. Wait for `E53 PASS simulation` and exit code 0. Keep the simulation ZIP and use the same extracted folder for the hardware run.
3. Insert only key A, keep B handy and run `2-YubiKeys.cmd`. Type `START` when prompted. Follow the prompts to register A, then B, then A as approver.
4. Check the approval for **one release to recipient A of the status of invoice 427 for the simulated Grok client**. Compare the entire recipient fingerprint in the approval with the separate `Expected recipient A` value. Type `YES` in capitals only if everything matches. Otherwise cancel.
5. Confirm role A and then role B as prompted. Expect `E53 PASS hardware` and exit code 0. The kit saves the ZIP and its checksum in `metingen\hardware\`.
6. To verify the ZIP without keys, extract a fresh copy of the same kit version and drag the measurement ZIP onto `3-Verify.cmd`. Look for `VERIFIED hardware`, the run ID, the matching digest and exit code 0. For the published **1.1** measurements, use [kit 1.1 and its verifier](#verification).

### What a shared measurement ZIP contains

The archive includes test public keys, signatures, timestamps, process IDs, software versions and synthetic evidence. It does not include your PIN or plaintext PRF output. Signed authenticator data can contain encrypted extension output. The kit does not request manufacturer attestation, so the ZIP cannot prove which physical device was used.

We welcome both successful and failed results. If you want to share yours, [open a public GitHub issue](https://github.com/Husstege/v-sec/issues/new) with the kit version and outcome. Review the measurement ZIP before attaching it with its SHA-256. If no ZIP was produced, describe where the run stopped and redact personal details. **Never share your full working folder, PIN or secrets.**

## E53 [M] · Measured with kit 1.1

The operator downloaded [kit 1.1 from GitHub](https://github.com/Husstege/v-sec/blob/adedc7c343f09dab154e727250e68bb5e79fc952/E53/V-SEC-E53-Windows-1.1.zip). The original protocol and distribution were public before both runs. [Release v1.0](https://github.com/Husstege/v-sec/releases/tag/v1.0) was published at 11:28:53 UTC on 12 December 2026. Its [Zenodo archive](https://doi.org/10.5281/zenodo.25122570) contains the same kit, SHA-256 `f110378540bb42bb37fcc9c94eedaee530fd89963fe9d7bc50c06c92e0bc5d31`. The two measurements below were added to main afterwards. They are outside the frozen v1.0 archive.

### Original measurement files

These two ZIPs require kit 1.1. For the English edition, see [kit 1.2 measurements](#english-kit-12).

- [Hardware · 20261212T113251Z-4abede4b](../results/runs/20261212T113251Z-4abede4b/20261212T113251Z-4abede4b.zip) · [SHA-256 file](../results/runs/20261212T113251Z-4abede4b/20261212T113251Z-4abede4b.zip.sha256)  
  `5c978bad7b41b0c6dd64e44114f80f391edd129099ad6c0709d9c08b95f9f0a5`
- [Simulation · 20261212T113103Z-fa7319de](../results/runs/20261212T113103Z-fa7319de/20261212T113103Z-fa7319de.zip) · [SHA-256 file](../results/runs/20261212T113103Z-fa7319de/20261212T113103Z-fa7319de.zip.sha256)  
  `6d578a9cc117d1f77f424b74a5639e8684b5ab039d6f8b3bb219f72a0dee8e7d`

Both runs used Python 3.12.14, .NET SDK 8.0.428, python-fido2 2.2.1 and cryptography 50.0.2. The 294 recorded hashes match across this pair. The report's source baseline 616e0e8 identifies the upstream selection. The distribution first appeared in adedc7c. The subsequent commit 804b32e only adjusted the citation.

### What the runs showed

The initial check read all 96 packs with their own contexts. The local Grok test client requested the payment status of invoice 427 for recipient A. One approval produced two shares. The signed receipt matched the expected value. Exactly one of 96 packs and one of 96 references opened for that target. The observer recorded both role processes exiting before forwarding.

| Request | Result | Shares in simulation | Shares in hardware |
| --- | --- | ---: | ---: |
| before | no-approval | 0 | 0 |
| first | released | 2 | 2 |
| after | no-approval | 0 | 0 |
| repeat | binding | 0 | 0 |
| new-nonce | binding | 0 | 0 |
| amount | scope | 0 | 0 |
| iban | scope | 0 | 0 |
| 428 | scope | 0 | 0 |
| destination | destination | 0 | 0 |

The reuse attempts failed before expiry. They do not isolate the effect of the consumption ledger. The two earlier simulation runs and hardware run before public protocol registration are separate from this measurement.

### Verification

Check the archive digests. Extract a clean copy of kit 1.1. Drag each measurement ZIP onto `3-Controle.cmd` or run the following from the kit directory with the evidence stored outside it. Use a trusted kit and avoid running any source inside a measurement ZIP.

```powershell
py -3.12 -I -S -B run.py verify "C:\evidence\20261212T113103Z-fa7319de.zip"
py -3.12 -I -S -B run.py verify "C:\evidence\20261212T113251Z-4abede4b.zip"
```

Look for VERIFIED, the matching mode, run ID and digest, and exit code 0. No hardware is needed for this check. Signed authenticator data can include encrypted extension output. The original signed bytes have been preserved. Each adjacent controle.json is a byte-for-byte extract for the evidence checker. The matching report and manifest are inside the ZIP.

### English kit 1.2

The operator ran the published [English Windows kit](en/README.md) with two external keys on 12 December 2026. **Both the hardware trial and its required simulation passed.** These runs supplement the original E53 [M] measurements with kit 1.1. The same operator used the same PC. Independent replication remains open.

- [Hardware · 20261212T123054Z-9f0cf9ff](../results/runs/20261212T123054Z-9f0cf9ff/20261212T123054Z-9f0cf9ff.zip) · [SHA-256 file](../results/runs/20261212T123054Z-9f0cf9ff/20261212T123054Z-9f0cf9ff.zip.sha256)  
  `0b029743b76aa86ad023bdea68b6812ec47c9efc5dbdacfb497f386c8b79115a`
- [Simulation · 20261212T122949Z-a009eaf8](../results/runs/20261212T122949Z-a009eaf8/20261212T122949Z-a009eaf8.zip) · [SHA-256 file](../results/runs/20261212T122949Z-a009eaf8/20261212T122949Z-a009eaf8.zip.sha256)  
  `0527a2e40f5ded9f02469b96130bf22f45d493f497179a9f608facad1efd6cb6`

Each run produced the same nine outcomes as the two 1.1 runs above. One approval for the simulated Grok client gave recipient A two shares. Only the status of invoice 427 opened (1 of 96 packs). Eight requests received zero shares. Both reuse attempts failed the binding check while the approval was still valid. The local process monitor recorded both roles exiting before forwarding.

**How to verify these two files.** Use a fresh copy of [kit 1.2](en/V-SEC-E53-Windows-1.2.zip) and check its [SHA-256](en/SHA256SUMS.txt). Drag each ZIP onto `3-Verify.cmd`. Check the mode, run ID and digest against the entries above. The English confirmation is `YES`. The signed purpose is in English. Use kit 1.1 for the original Dutch measurements.

The 1.2 distribution contains 67 files listed in `SOURCE.json` plus that manifest itself. Both new reports match all 68 files. All 295 recorded hashes match between the two runs. The six .NET build outputs also match the 1.1 runs. The measured distribution is unchanged, so the README inside its ZIP describes the earlier software-only status. Both measurement pairs postdate the v1.0 Zenodo archive.

Two fresh 1.2 simulations on Windows (20261212T114309Z-28e0f1b4 and 20261212T114310Z-559a5296) reproduced all nine rows. Copies with an altered source, altered binary, wrong share count or changed invoice failed verification.

### Limits

[M] is the project's internal measurement status. One Windows PC, one account, synthetic data and a simulated agent. The physical run used two external keys as identified by the operator and ES256 task approval. No manufacturer attestation, proof of memory erasure, protection against a privileged administrator, independent hardware replication or production certification. The simulated agent has no live Grok connection.

Software under Apache-2.0. Original documentation and results under CC BY 4.0. Third-party terms are preserved.
