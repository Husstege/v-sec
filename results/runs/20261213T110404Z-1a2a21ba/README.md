# E59 · Who may read which customer fields?

**[M] Measured · 13 December 2026 · V-SEC by Emil Husstege**

Sales and Finance asked for information about the same synthetic customer, 00000427. Each received the two fields allowed for that job. Both employees signed requests that mixed allowed and forbidden fields. The system refused both whole requests.

| Job | Fields delivered | Encrypted bytes read | Daily counter |
|---|---|---:|---|
| Sales | Name and phone | 216 | 199 → 200 |
| Finance | Outstanding balance and IBAN | 104 | 199 → 200 |
| Twelve refused requests | None | 0 | No change |

The other refusals covered a changed employee, recipient or customer, an approval replay and an attempt above the limit for each employee. No refused service request started a role worker. The four workers involved in the two releases exited before delivery according to local process records.

## What was protected

A Windows source encrypted and read back 6,200,000 synthetic customer records in 31,000,000 blocks (6,348,800,000 bytes). Four fields per customer have separate blocks. The other 54 columns share a fifth block. Neither service request read that fifth block. Separate control tests did exercise it. The invoice history was outside the trial.

One operator used two physical FIDO2 keys with distinct registrations for employees and roles. The keys unlocked the roles through PRF and confirmed the tasks. A separate Linux host relayed 114 messages. The scan found none of the four released values in the tested encodings, with 16 positive controls. Identifiers, field names and message sizes remain visible.

Before and after the requests, the observer scanned a copy of the kit directory for 68 known patterns. It found zero matches in 1,047 files before and 1,048 after. Each single-key check refused 15 of 15 control slots. After a cold restart from paths alone, both keys together opened 15 of 15. Each role rejected all five changes to its wrapped secret.

## Verify the result

- [Unmodified hardware archive](20261213T110404Z-1a2a21ba.zip) and [SHA-256](20261213T110404Z-1a2a21ba.zip.sha256)
- [Preregistered code and protocol](https://github.com/Husstege/v-sec/tree/04badc1f4455b3963ca10a201162c4e4352448e6/E59) · [GitHub push record](e59-github-activity.json)
- [Review summary](verification.json) · [Local segment check](verify-with-segments.json) · [Four segment hashes](SEGMENTS.sha256) · [Separate verification script](crosscheck.py) and [output](crosscheck.json)
- [Synthetic customer table](https://github.com/Husstege/telnova/releases/tag/v0.4) · download only the customer Parquet file (493 MB).

The evidence intentionally includes two disposable recipient private keys for this synthetic test. Never publish operational keys. The ZIP contains data only. Compare its SHA-256 with **6faffd5b71b1e9d1f3c3b2668d434453518fbc91dd366c7fab751b6c27df9725**. From the repository root, use the [Windows verification instructions](../../../E59/README.md) or Python 3.12 with DuckDB 2.0.1, cryptography 50.0.2 and fido2 2.2.1. Replace CUSTOMERS.parquet with the path to the downloaded table.

~~~text
python -B E59/audit59.py results/runs/20261213T110404Z-1a2a21ba/20261213T110404Z-1a2a21ba.zip CUSTOMERS.parquet
python -B results/runs/20261213T110404Z-1a2a21ba/crosscheck.py results/runs/20261213T110404Z-1a2a21ba/20261213T110404Z-1a2a21ba.zip CUSTOMERS.parquet
~~~

Both checks should reconstruct four values. Without the original four segment files, offline verification skips checking their positions against disk. The separate script was written after the run. It is not part of the preregistered kit.

## Evidence and limits

GitHub recorded the push at 10:59:25 UTC. The trial host recorded the run start at 11:04:04 UTC, 279 seconds later. The review checked A1–A15 and reconstructed all four values using separate code. Each contribution by itself failed to open the corresponding block in all eight checks. The review checked six employee signatures, four role unlocks, four signed commitments and fourteen source receipts. All 14 decisions matched the software rehearsal. An additional check rejected 18 deliberately altered reports.

The full readback, file and traffic scans, exit times and segment positions rely on local instrumentation. The timing resolution was around 15 ms. The copy was a directory, not a disk image. One Windows account hosted the source, roles, recipients and shared SQLite ledger. The original source table stayed outside the kit. The trial did not cover compromise of a running host, a full working day or an AI agent. There is no manufacturer attestation. External hardware replication remains open.
