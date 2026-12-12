# About this public copy

This repository is the public copy of V-SEC Research Prototype 1.0 by Emil Husstege (private tag `v1.0-research`, release notes added afterwards). Its history starts fresh. The private repository keeps the full history, every file below, and all raw files byte for byte.

## Left out

| File in the private version | SHA-256 | Why |
|---|---|---|
| `results/runs/20261211T151047Z-5decdc20/received/Vault-factuur-hardware-A-20261211T151047Z-5decdc20-voor-Claude.zip` | `974f14d4e9d2a822e3f2de3fc504c3188110b0548792a3714ec5485a585694b1` | Holds the private consumer-ui sources and built binaries. The run's own files (`received/run/`, the check, the manifest) are here. |
| `results/transfers/20261211T101010Z-part-a-patched/Deel-A-gepatcht-vier-kopieen-20261211.zip` (212 MB) | `66aa83ed404f1026eef7904b50bd3f292bad7e1e4361a89b10061a14310bf3d6` | Full copies of a test stick, including the compiled application. Its two packs-only copies are here unchanged in `results/transfers/20261211T101010Z-part-a-patched/packs-copies/` (384 files, byte-equal to the stick listings in E46's `received/interim/`). |
| `docs/yubico/BRIEFING_2026-12-07.md` | `c6b883a8a52c2b8bc5237a3214bc25f67d42bf362bbf0f26b0de9da12d6eac70` | Internal meeting brief, not sent. |
| `docs/drafts/python-fido2-report.md` | `5120a241d364ea2c657c011b83bc375460de416443c51b01ded0146f9241a5de` | Draft report to a vendor, not sent. |
| `results/transfers/20261212T084125Z-e51-herhaling/README.md` | `105c246674a138c1ee6d2cf3cd30c8898291de885aeeb9356a7126650f4319ad` | Internal handoff note linking the private repository; the E51 check itself is in `results/runs/20261212T084125Z-b6f10d3e/`. |

Where the evidence register or a manifest names one of these files, it refers to the private copy.

## Changed or added for publication

- Added: `LICENSE` (Apache License 2.0), `NOTICE`, `LICENSE-DOCS.md` (CC BY 4.0), `PUBLIC_COPY.md`, and `evidence/private-history.txt`: the hash and time of every commit of the private history, so that the commit ids in the evidence register can be placed in order. A hash in that list proves nothing by itself; the commits are not public.
- Changed: `tools/evidence_check.py` reports a commit id from that list as "in the private research history" (not checked) instead of as missing; `README.md`, `RELEASE_NOTES.md` (wording for the public copy), `LICENSING.md` (the proposal became the licence statement), `CITATION.cff`, `.gitattributes`.
- Correction, original left as it is: `results/runs/20261212T082245Z-f2b85a29/Nacontrole-f2b85a29.md` links its zip under a Windows folder; the zip is `20261212T082245Z-f2b85a29.zip` in the same folder.

## What you can check from this copy

| Kind | Results |
|---|---|
| Rerun here, without keys | The software arms of E45 and E49 (run from this tree on Linux before publication), the test suite, `tools/evidence_check.py` and `tools/run_manifest.py check`. Needs Python 3.12 or newer, .NET 8, `cryptography` and `fido2==2.2.1`. Other harnesses in `experiments/` may need inputs that are not in this copy; check each before relying on it. |
| Rerun here on Windows with FIDO2 keys | E50 with keys A and B: `Start-Rolsleutels.cmd --out <folder outside the checkout>`. E47 with key A only: `python -B -m experiments.product_key.unit_hardware_a --out <folder outside the checkout>` (no separate start script). |
| Archived measurements, not rerunnable from this copy alone | **E44 and E51.** The recorded results can be checked using the supplied evidence. Repeating E44 on hardware also requires the patched Windows application builds (Start.exe, the DataLense sandbox host, and projects such as Vsec.AppBase that are not in this copy) and an empty test drive. The E51 adapter and its verifier are included; recreating the frozen E51 run additionally requires the original base export (`basis.zip`) and the matching .NET build outputs, which the adapter's pinned pre-check expects. The software comparisons and the browser demo do not replace either hardware trial. A separate, publicly reproducible repeat of E51 is planned. |
| Recompute from the archived files | The hardware runs E44 to E51 and the series E52: signatures, approvals, counts and hashes, from the raw files and the included checks. E46's PACKS rows can be rerun on the packs-only copies. |
| Only in the private version | Rebuilding the Vault part of E48 (needs consumer-ui) and E46's DRIVE and STICK rows (need the full stick copies). |

Negative results, failed attempts and limits are kept in the register and in `results/failed/`.

## Known non-secret details in raw files

Raw files are kept byte for byte, because their hashes and signatures are part of the evidence. They contain some details that are not secret but that you should know about: local Windows paths of the test PC (with the user name Emil), the host name of the test PC in two XML files inside the night-series archive, and in E35's `stdout.json` material of a local OpenTDF test setup: access tokens from a local test issuer, all expired on 9 December 2026, and signed request bodies and DPoP proofs, which carry no expiry of their own but are bound to that local test setup, which no longer exists. The fixed test values in `experiments/k9b_opentdf/run.py` are local test data. `vsec-core-snapshot/` contains fixed Windows paths of the original development machine.
