# E56 | Evidence and checking instructions

V-SEC by Emil Husstege · https://v-sec.nl

Read [E56-RESULTS.md](E56-RESULTS.md) for the full results. The historical [kit 1.1 and protocol](https://github.com/Husstege/v-sec/tree/1daceb4aacde94b60f3cca1f3bfc1b9158cbb9f4/E55) still carry their original E55 file names. In the evidence register the physical run is E56.

| Run | Evidence | Checksum |
|---|---|---|
| Hardware | [20261213T074646Z-e771daf4](20261213T074646Z-e771daf4.zip) | [SHA-256](20261213T074646Z-e771daf4.zip.sha256) |
| Software reference | [20261212T230014Z-4edf3966](20261212T230014Z-4edf3966.zip) | [SHA-256](20261212T230014Z-4edf3966.zip.sha256) |

Use only the synthetic TelNova v0.4 customer table. You do not need the invoices, the two physical keys or a fresh run to verify the released values. These ZIPs deliberately disclose disposable recipient keys for the four synthetic values. Never follow this practice with real data or operational keys.

1. Check both ZIP hashes and the customer file against the hashes in the report. Extract the original kit separately and start its 3-Verify.cmd. The historical prompt says 1.0. Select the **1.1** measurement ZIP and your customer Parquet file.
2. To independently reconstruct the delivered values without running the kit, use Python 3.12 with DuckDB 2.0.1, cryptography 50.0.2 and fido2 2.2.1. Run the following in this folder.

~~~text
python -I check_receipts.py 20261213T074646Z-e771daf4.zip telnova-v0.4-customers.parquet
~~~

3. Optional segment validation requires the four encrypted segments from this same hardware run. Compare them with SEGMENTS.sha256. Pass their folder as the final argument to check_receipts.py. Use only the corresponding simulation segments if checking the software ZIP.

The additional checker validated six signatures, eight wrapped contributions, four reconstructed fields, the four segment hashes and the exact positions of all four blocks in each run on the original machine. It does not attest physical device models or prove that a new party has reproduced the experiment. No segment download is required for value verification.
