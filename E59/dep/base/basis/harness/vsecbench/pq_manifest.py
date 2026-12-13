"""Signed snapshot and inclusion checks for a phase-2 key release."""

from dataclasses import dataclass
from hashlib import sha256
from hmac import compare_digest
from struct import pack, unpack
from threading import Lock

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives.asymmetric.mldsa import MLDSA65PrivateKey, MLDSA65PublicKey

from .hybrid_wrap import TokenPublic
from .pq_share_wrap import ShareBinding, recipient_fingerprint, unwrap_share


_MANIFEST_DOMAIN = b"VSEC-PQ manifest v1\x00"
_LATEST_DOMAIN = b"VSEC-PQ latest v1\x00"
_SIGNATURE_SIZE = 3309


class ManifestDenied(ValueError):
    """No share was released for this request."""


def _uint(number: int) -> bytes:
    if type(number) is not int or not 0 <= number < 2**64:
        raise ManifestDenied("Expected unsigned 64-bit integer")
    return pack(">Q", number)


def _text(value: str) -> bytes:
    if not isinstance(value, str):
        raise ManifestDenied("Expected text")
    raw = value.encode("utf-8")
    if not 1 <= len(raw) <= 255:
        raise ManifestDenied("Expected 1 to 255 UTF-8 bytes")
    return bytes([len(raw)]) + raw


def _digest(value: bytes) -> bytes:
    if not isinstance(value, bytes) or len(value) != 32:
        raise ManifestDenied("Expected a SHA-256 digest")
    return value


def _signed(unsigned: bytes, signature: bytes) -> bytes:
    if not isinstance(signature, bytes) or len(signature) != _SIGNATURE_SIZE:
        raise ManifestDenied("Invalid ML-DSA-65 signature size")
    return unsigned + signature


def _split_signed(blob: bytes, domain: bytes, tail_size: int) -> tuple[str, bytes, bytes]:
    if not isinstance(blob, bytes) or not blob.startswith(domain) or len(blob) <= len(domain):
        raise ManifestDenied("Invalid signed document format")
    start = len(domain) + 1
    end = start + blob[len(domain)]
    if start == end or len(blob) != end + tail_size + _SIGNATURE_SIZE:
        raise ManifestDenied("Invalid signed document length")
    try:
        dataset = blob[start:end].decode("utf-8")
    except UnicodeDecodeError as error:
        raise ManifestDenied("Invalid dataset encoding") from error
    return dataset, blob[end:end + tail_size], blob[-_SIGNATURE_SIZE:]


def _leaf(data: bytes) -> bytes:
    return sha256(b"\x00" + data).digest()


def _node(left: bytes, right: bytes) -> bytes:
    return sha256(b"\x01" + left + right).digest()


@dataclass(frozen=True)
class Entry:
    binding: ShareBinding
    recipient: bytes
    ciphertext_hash: bytes
    envelope_hash: bytes

    @classmethod
    def from_storage(cls, binding: ShareBinding, recipient: TokenPublic, ciphertext: bytes, envelope: bytes):
        return cls(binding, recipient_fingerprint(recipient),
                   sha256(ciphertext).digest(), sha256(envelope).digest())

    def identity(self) -> bytes:
        return self.binding.associated_data() + bytes([self.binding.role]) + _digest(self.recipient)

    def encoded(self) -> bytes:
        return self.identity() + _digest(self.ciphertext_hash) + _digest(self.envelope_hash)


@dataclass(frozen=True)
class Inclusion:
    index: int
    siblings: tuple[bytes, ...]

    def verify(self, entry: Entry, count: int, root: bytes) -> None:
        if type(self.index) is not int or not 0 <= self.index < count:
            raise ManifestDenied("Invalid inclusion index")
        node = _leaf(entry.encoded())
        index, consumed = self.index, 0
        while count > 1:
            if (index ^ 1) < count:
                if consumed == len(self.siblings):
                    raise ManifestDenied("Short inclusion proof")
                sibling = _digest(self.siblings[consumed])
                node = _node(sibling, node) if index % 2 else _node(node, sibling)
                consumed += 1
            index //= 2
            count = (count + 1) // 2
        if consumed != len(self.siblings) or not compare_digest(node, root):
            raise ManifestDenied("Invalid inclusion proof")


@dataclass(frozen=True)
class Header:
    dataset: str
    version: int
    count: int
    root: bytes

    def encoded(self) -> bytes:
        if self.count == 0:
            raise ManifestDenied("Empty manifest")
        return (_MANIFEST_DOMAIN + _text(self.dataset) + _uint(self.version)
                + _uint(self.count) + _digest(self.root))

    def fingerprint(self) -> bytes:
        return sha256(self.encoded()).digest()


@dataclass(frozen=True)
class SignedManifest:
    header: Header
    signature: bytes

    def encoded(self) -> bytes:
        """Signed manifest bytes, followed by its fixed-size ML-DSA-65 signature."""
        return _signed(self.header.encoded(), self.signature)

    @classmethod
    def from_bytes(cls, blob: bytes):
        dataset, tail, signature = _split_signed(blob, _MANIFEST_DOMAIN, 48)
        version, count, root = unpack(">QQ32s", tail)
        return cls(Header(dataset, version, count, root), signature)


@dataclass(frozen=True)
class Latest:
    dataset: str
    version: int
    manifest_hash: bytes
    issued_at: int
    expires_at: int
    signature: bytes

    def unsigned(self) -> bytes:
        issued = _uint(self.issued_at)
        expires = _uint(self.expires_at)
        if self.issued_at >= self.expires_at:
            raise ManifestDenied("Empty latest-version validity interval")
        return (_LATEST_DOMAIN + _text(self.dataset) + _uint(self.version)
                + _digest(self.manifest_hash) + issued + expires)

    @classmethod
    def issue(cls, manifest: SignedManifest, issued_at: int, expires_at: int, signer: MLDSA65PrivateKey):
        header = manifest.header
        unsigned = cls(header.dataset, header.version, header.fingerprint(), issued_at, expires_at, b"")
        return cls(header.dataset, header.version, unsigned.manifest_hash, issued_at, expires_at,
                   signer.sign(unsigned.unsigned()))

    def encoded(self) -> bytes:
        return _signed(self.unsigned(), self.signature)

    @classmethod
    def from_bytes(cls, blob: bytes):
        dataset, tail, signature = _split_signed(blob, _LATEST_DOMAIN, 56)
        version, digest, issued_at, expires_at = unpack(">Q32sQQ", tail)
        return cls(dataset, version, digest, issued_at, expires_at, signature)


class ManifestTree:
    """Provisioning-side tree. A role host needs only one leaf and its proof."""

    def __init__(self, dataset: str, version: int, entries):
        _text(dataset)
        _uint(version)
        leaves = []
        self._indices = {}
        for entry in entries:
            binding = entry.binding
            if binding.dataset != dataset or binding.version != version:
                raise ManifestDenied("Manifest mixes datasets or versions")
            identity = entry.identity()
            if identity in self._indices:
                raise ManifestDenied("Duplicate manifest entry")
            self._indices[identity] = len(leaves)
            leaves.append(_leaf(entry.encoded()))
        if not leaves:
            raise ManifestDenied("Empty manifest")
        self._levels = [leaves]
        while len(leaves) > 1:
            level = [_node(left, right) for left, right in zip(leaves[::2], leaves[1::2])]
            if len(leaves) % 2:
                level.append(leaves[-1])
            self._levels.append(level)
            leaves = level
        self.header = Header(dataset, version, len(self._indices), leaves[0])

    def sign(self, signer: MLDSA65PrivateKey) -> SignedManifest:
        return SignedManifest(self.header, signer.sign(self.header.encoded()))

    def proof(self, entry: Entry) -> Inclusion:
        original_index = index = self._indices[entry.identity()]
        siblings = []
        for level in self._levels[:-1]:
            if (index ^ 1) < len(level):
                siblings.append(level[index ^ 1])
            index //= 2
        return Inclusion(original_index, tuple(siblings))


class ManifestRelease:
    """Role-local verifier. The signer, clock and binding originate in trusted code."""

    def __init__(self, dataset: str, signer: MLDSA65PublicKey):
        self._dataset = dataset
        self._signer = signer
        self._highest: Header | None = None
        self._lock = Lock()

    def _accept_version(self, manifest: SignedManifest, latest: Latest, now: int) -> Header:
        header = manifest.header
        _uint(now)
        latest_message = latest.unsigned()
        if header.dataset != self._dataset or (latest.dataset, latest.version) != (header.dataset, header.version):
            raise ManifestDenied("Manifest scope differs from the signed latest version")
        if not latest.issued_at <= now < latest.expires_at:
            raise ManifestDenied("Latest-version assertion is outside its validity interval")
        digest = header.fingerprint()
        if not compare_digest(_digest(latest.manifest_hash), digest):
            raise ManifestDenied("Latest-version assertion names a different manifest")
        try:
            self._signer.verify(manifest.signature, header.encoded())
            self._signer.verify(latest.signature, latest_message)
        except InvalidSignature as error:
            raise ManifestDenied("Invalid ML-DSA signature") from error
        if self._highest is not None:
            if header.version < self._highest.version:
                raise ManifestDenied("Manifest version rollback")
            if header.version == self._highest.version and header != self._highest:
                raise ManifestDenied("Conflicting manifest for version")
        self._highest = header
        return header

    def release(self, manifest: SignedManifest, latest: Latest, entry: Entry, proof: Inclusion, *,
                binding: ShareBinding, ciphertext: bytes, envelope: bytes,
                token, recipient: TokenPublic, now: int) -> bytes:
        """Release one manifest-bound share after the caller has authorized the binding."""
        with self._lock:
            header = self._accept_version(manifest, latest, now)
            if (binding.dataset, binding.version) != (header.dataset, header.version) or binding != entry.binding:
                raise ManifestDenied("Manifest entry differs from the authorized binding")
            proof.verify(entry, header.count, header.root)
            if entry != Entry.from_storage(binding, recipient, ciphertext, envelope):
                raise ManifestDenied("Ciphertext, recipient or envelope does not match the manifest")
            try:
                return unwrap_share(envelope, token, recipient, binding)
            except (InvalidTag, ValueError) as error:
                raise ManifestDenied("Hybrid share unwrap refused") from error
