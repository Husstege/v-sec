# Failed acceptance attempt 20261211T085118Z-ae4c42ba (product patch, T1 to T9)

Run on the user's Windows pc on 11 December 2026, Windows WebAuthn API 9 (prf supported), `git_dirty: false`, commit
`6a0119b` (a local commit; all 19 source hashes in the report equal the files of `2dd8cb4` on `claude/product-key-patch`).
Package `T1-T9-20261211T085118Z-ae4c42ba.zip`, SHA-256 `12ee5d3c71143c1d97042a70825e669773a55a0e004d705ec3208fbd2735eef6`,
holding `stdout.json` and `manifest.json` (copied unchanged to `received/`; the operator data was left out).

**Where it stopped:** at the registration of key A, before T1: `KEY_REFUSED Sleutel A: Windows of de sleutel zette prf
niet aan bij de registratie.` Key B was not reached; the test stick (J:) holds nothing but System Volume Information.

**Why (from the code, not yet measured):** the C# adapter decided on Windows' `bPrfEnabled` alone. The route that worked
in E43 (python-fido2) differs twice: it reads `hmac-secret` from the key's own authenticator data, and it sent an eval
salt at registration (the fix after the first E43 attempt). The run did not record those signals separately, so it is
not known whether key A refused the extension or the adapter missed a confirmation.

**Change after this attempt:** the adapter sends an eval salt at registration (`pPRFGlobalEval`), records the three
signals separately and no longer stops on them; the prf request after the registration decides. Before a new acceptance
run, `experiments/product_key/probe_key.py` (`Start-Sleutelprobe.cmd`) checks one key: registration signals, then two
prf requests with one salt (lengths and equality only).
