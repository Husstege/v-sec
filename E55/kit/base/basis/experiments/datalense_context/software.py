"""A software stand-in for a FIDO2 key with hmac-secret, reached through WebAuthn's prf extension, for the logic test
of part B before the hardware run. Not a security claim about any key.

As CTAP2 specifies, each credential has two random secrets, one used with and one without user verification; the
WebAuthn prf extension hashes its input first: hmac-secret salt = SHA-256("WebAuthn PRF" || 0x00 || salt).
"""

import hashlib
import hmac
import secrets


class SoftwarePrfKey:
    def __init__(self):
        self.credential_id = secrets.token_bytes(32)
        self._with_uv, self._without_uv = secrets.token_bytes(32), secrets.token_bytes(32)
        self.calls = 0

    def prf(self, salt: bytes, user_verified: bool = True) -> bytes:
        self.calls += 1
        hmac_salt = hashlib.sha256(b"WebAuthn PRF\x00" + salt).digest()
        return hmac.new(self._with_uv if user_verified else self._without_uv, hmac_salt, hashlib.sha256).digest()
