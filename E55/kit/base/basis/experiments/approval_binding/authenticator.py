"""A software FIDO2 authenticator: WebAuthn registration and assertions as a security key makes them.

ES256 (P-256) or ML-DSA-65 (FIPS 204, COSE -49), authenticatorData with the UP and UV flags and a signature counter, clientDataJSON with type,
challenge and origin. It has no display and no PIN; user presence and verification are flags it is told to set.
The arguments that a real key would not let a caller choose (flags, counter, origin, RP ID) exist to build the
negative controls of the experiment.
"""

from __future__ import annotations

import hashlib
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey
from fido2.cose import ES256, MLDSA65
from fido2.webauthn import (AttestationObject, AttestedCredentialData, AuthenticationResponse,
                            AuthenticatorAssertionResponse, AuthenticatorAttestationResponse, AuthenticatorData,
                            CollectedClientData, RegistrationResponse)

FLAG = AuthenticatorData.FLAG
ALGORITHMS = {"ES256": (lambda: ec.generate_private_key(ec.SECP256R1()), ES256),
              "ML-DSA-65": (MLDSA65PrivateKey.generate, MLDSA65)}
COSE_ALGORITHM = {name: cose.ALGORITHM for name, (_, cose) in ALGORITHMS.items()}


def sign(key, data: bytes) -> bytes:
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return key.sign(data, ec.ECDSA(hashes.SHA256()))
    return key.sign(data)                         # ML-DSA, pure, empty context


class SoftwareAuthenticator:
    def __init__(self, rp_id: str, origin: str, algorithm: str = "ES256"):
        self.rp_id, self.origin, self.algorithm = rp_id, origin, algorithm
        generate, self.cose = ALGORITHMS[algorithm]
        self.key = generate()
        self.credential_id = os.urandom(32)
        self.counter = 0

    def make_credential(self, challenge: bytes) -> RegistrationResponse:
        credential = AttestedCredentialData.create(b"\0" * 16, self.credential_id,
                                                   self.cose.from_cryptography_key(self.key.public_key()))
        auth_data = AuthenticatorData.create(hashlib.sha256(self.rp_id.encode()).digest(),
                                             FLAG.UP | FLAG.UV | FLAG.AT, self.counter, credential)
        client_data = CollectedClientData.create(CollectedClientData.TYPE.CREATE.value, challenge, self.origin)
        attestation = AttestationObject.create("none", auth_data, {})
        return RegistrationResponse(raw_id=self.credential_id, response=AuthenticatorAttestationResponse(
            client_data=client_data, attestation_object=attestation))

    def get_assertion(self, challenge: bytes, *, user_present=True, user_verified=True, counter=None,
                      origin=None, rp_id=None, key=None, credential_id=None) -> AuthenticationResponse:
        if counter is None:
            self.counter += 1
            counter = self.counter
        flags = (FLAG.UP if user_present else FLAG(0)) | (FLAG.UV if user_verified else FLAG(0))
        auth_data = AuthenticatorData.create(hashlib.sha256((rp_id or self.rp_id).encode()).digest(), flags, counter)
        client_data = CollectedClientData.create(CollectedClientData.TYPE.GET.value, challenge, origin or self.origin)
        signature = sign(key or self.key, bytes(auth_data) + client_data.hash)
        return AuthenticationResponse(raw_id=credential_id or self.credential_id, response=AuthenticatorAssertionResponse(
            client_data=client_data, authenticator_data=auth_data, signature=signature))
