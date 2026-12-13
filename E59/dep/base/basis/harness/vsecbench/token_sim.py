"""Software simulator of a PIV token with ML-KEM support.

Status [G] as a simulator only. It mirrors the interface found by source
inspection of yubikit 1.0.0-beta.0 (``PivSession.decapsulate(slot, ct)`` and
``calculate_secret``) and of the firmware >= 6.0.0 gate. It is NOT evidence
about real YubiKey behaviour: latency, PIN/touch handling, import acceptance
and attestation on hardware are open hypotheses (ARCHITECTURE_PQ.md section 9.3).

Private keys are held only inside the simulator and have no export path, to
model non-extractable keys generated on the device.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum, IntEnum

from cryptography.hazmat.primitives.asymmetric import mlkem, x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat


class KeyType(IntEnum):  # values as in yubikit
    X25519 = 0xE1
    MLKEM768 = 0xE6
    MLKEM1024 = 0xE7


class PinPolicy(Enum):
    NEVER = "never"
    ONCE = "once"
    ALWAYS = "always"


class TouchPolicy(Enum):
    NEVER = "never"
    ALWAYS = "always"


_CT_LEN = {KeyType.MLKEM768: 1088, KeyType.MLKEM1024: 1568}
_MLKEM = {KeyType.MLKEM768: mlkem.MLKEM768PrivateKey, KeyType.MLKEM1024: mlkem.MLKEM1024PrivateKey}


class NotSupportedError(Exception):
    pass


class PinRequiredError(Exception):
    pass


class TouchRequiredError(Exception):
    pass


@dataclass
class _Slot:
    key_type: KeyType
    private: object
    public: bytes
    pin_policy: PinPolicy
    touch_policy: TouchPolicy
    generated: bool


class SimToken:
    def __init__(self, serial: str, pin: str = "123456", firmware=(6, 0, 0),
                 latency_ms: float = 0.0, allow_import: bool = False,
                 touch=lambda: True, meter=None):
        self.serial = serial
        self.firmware = tuple(firmware)
        self.latency_ms = latency_ms
        self.allow_import = allow_import
        self._pin = pin
        self._pin_verified = False
        self._touch = touch
        self._slots: dict[int, _Slot] = {}
        self.meter = meter
        self.operations = 0

    def _require_type(self, key_type: KeyType) -> None:
        if key_type in _CT_LEN and self.firmware < (6, 0, 0):
            raise NotSupportedError(f"{key_type.name} requires firmware >= 6.0.0")
        if key_type == KeyType.X25519 and self.firmware < (5, 7, 0):
            raise NotSupportedError("X25519 requires firmware >= 5.7.0")

    def verify_pin(self, pin: str) -> None:
        if pin != self._pin:
            raise PinRequiredError("wrong PIN")
        self._pin_verified = True

    def generate_key(self, slot: int, key_type: KeyType,
                     pin_policy=PinPolicy.ONCE, touch_policy=TouchPolicy.NEVER) -> bytes:
        self._require_type(key_type)
        if key_type == KeyType.X25519:
            priv = x25519.X25519PrivateKey.generate()
        else:
            priv = _MLKEM[key_type].generate()
        pub = priv.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self._slots[slot] = _Slot(key_type, priv, pub, pin_policy, touch_policy, True)
        return pub

    def put_key(self, slot: int, private_key, pin_policy=PinPolicy.ONCE,
                touch_policy=TouchPolicy.NEVER) -> None:
        if not self.allow_import:
            raise NotSupportedError("import disabled in this simulation (hardware behaviour unknown)")
        if isinstance(private_key, x25519.X25519PrivateKey):
            key_type = KeyType.X25519
        elif isinstance(private_key, mlkem.MLKEM768PrivateKey):
            key_type = KeyType.MLKEM768
        else:
            key_type = KeyType.MLKEM1024
        self._require_type(key_type)
        pub = private_key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
        self._slots[slot] = _Slot(key_type, private_key, pub, pin_policy, touch_policy, False)

    def slot_metadata(self, slot: int) -> dict:
        s = self._slots[slot]
        return {"key_type": s.key_type.name, "generated": s.generated, "public_key": s.public,
                "pin_policy": s.pin_policy.value, "touch_policy": s.touch_policy.value}

    def _authorize(self, s: _Slot) -> None:
        if s.pin_policy != PinPolicy.NEVER and not self._pin_verified:
            raise PinRequiredError("PIN verification required")
        if s.touch_policy == TouchPolicy.ALWAYS and not self._touch():
            raise TouchRequiredError("touch not confirmed")
        if s.pin_policy == PinPolicy.ALWAYS:
            self._pin_verified = False
        self.operations += 1
        if self.meter is not None:
            self.meter.token_op(self.latency_ms)

    def decapsulate(self, slot: int, cipher_text: bytes) -> bytes:
        s = self._slots[slot]
        if s.key_type not in _CT_LEN:
            raise NotSupportedError("Decapsulation requires an ML-KEM key.")
        if len(cipher_text) != _CT_LEN[s.key_type]:
            raise ValueError(f"Expected {_CT_LEN[s.key_type]} bytes of ML-KEM ciphertext, got {len(cipher_text)}.")
        self._authorize(s)
        return s.private.decapsulate(cipher_text)

    def calculate_secret(self, slot: int, peer_public: bytes) -> bytes:
        s = self._slots[slot]
        if s.key_type != KeyType.X25519:
            raise NotSupportedError("calculate_secret supports X25519 only in this simulator")
        self._authorize(s)
        return s.private.exchange(x25519.X25519PublicKey.from_public_bytes(peer_public))
