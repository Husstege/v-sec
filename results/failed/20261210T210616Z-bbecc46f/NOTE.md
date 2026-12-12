# First attempt of part B (docs/DATALENSE_CONTEXT_PROTOCOL.md), 10 December 2026

Run `20261210T210616Z-bbecc46f` on the user's Windows 11 PC, clean checkout of `cf4e232` (source hashes equal that commit with Windows line endings). Stopped in the registration of key A: `prf_enabled` was null and the registration flags were 0x45 (no extension data), so the key was never asked for hmac-secret.

Cause, found here: the adapter asked for prf at registration with an empty object (`{"prf": {}}`), as WebAuthn specifies. python-fido2 2.2.1 parses that into an `AuthenticatorExtensionsPRFInputs` without values, which is falsy, and its Windows client then does not add the hmac-secret extension (`fido2/client/windows.py`, `make_credential`). With an eval salt the input is truthy. The adapter now sends a salt at registration (`0a2b968`); the test with a simulated client now models this behaviour and fails on the old adapter.

This is a client-library quirk, not a property of Windows or the key; it is kept as a failed attempt.
