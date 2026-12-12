# E53 · One approved invoice field on Windows

V-SEC by Emil Husstege · https://v-sec.nl

| Goal | Use |
| --- | --- |
| Run a new trial in English | [Kit 1.2](en/V-SEC-E53-Windows-1.2.zip) · [Instructions](en/README.md) · [English protocol](en/PROTOCOL.md) · [SHA-256](en/SHA256SUMS.txt) |
| Check the published measurements | [Kit 1.1, Dutch](V-SEC-E53-Windows-1.1.zip) · [Original protocol](PROTOCOL.md) · [SHA-256](SHA256SUMS.txt) |

## E53 [M] · Measured with kit 1.1

The operator downloaded [kit 1.1 from GitHub](https://github.com/Husstege/v-sec/blob/adedc7c343f09dab154e727250e68bb5e79fc952/E53/V-SEC-E53-Windows-1.1.zip). The original protocol and distribution were public before both runs. [Release v1.0](https://github.com/Husstege/v-sec/releases/tag/v1.0) was published at 11:28:53 UTC on 12 December 2026. Its [Zenodo archive](https://doi.org/10.5281/zenodo.25122570) contains the same kit, SHA-256 `f110378540bb42bb37fcc9c94eedaee530fd89963fe9d7bc50c06c92e0bc5d31`. The two measurements below were added to main afterwards. They are outside the frozen v1.0 archive.

### Original measurement files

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

The English kit is for new runs. Its signed purpose label and confirmation word (YES) are English. Its original Dutch protocol is byte-identical to 1.1. The checks require a matching source manifest. Verify the archived 1.1 measurements with 1.1.

Two fresh 1.2 simulations on Windows (20261212T114309Z-28e0f1b4 and 20261212T114310Z-559a5296) reproduced all nine rows. Copies with an altered source, altered binary, wrong share count or changed invoice failed verification. No 1.2 hardware result is claimed.

### Limits

[M] is the project's internal measurement status. One Windows PC, one account, synthetic data and a simulated agent. The physical run used two external keys as identified by the operator and ES256 task approval. No manufacturer attestation, proof of memory erasure, protection against a privileged administrator, independent hardware replication or production certification. The simulated agent has no live Grok connection.

Software under Apache-2.0. Original documentation and results under CC BY 4.0. Third-party terms are preserved.
