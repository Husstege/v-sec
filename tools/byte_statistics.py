import argparse
import hashlib
import json
import math
import platform
import zlib
from collections import Counter
from pathlib import Path


HISTORICAL_SIZE = 333_649
HISTORICAL_HEADER = 128
HISTORICAL_SHA256 = "336fd47541f79495f98a48c160eb5ae61e41cfa15911cae1d2cc41254b478770"
BYTE_VALUES = 256


def byte_statistics(sample: bytes) -> dict:
    size = len(sample)
    if not size:
        raise ValueError("byte statistics require a nonempty sample")
    counts = Counter(sample)
    expected_count = size / BYTE_VALUES
    entropy = -math.fsum(
        (count / size) * math.log2(count / size) for count in counts.values()
    )
    chi_square = math.fsum(
        (counts[value] - expected_count) ** 2 / expected_count
        for value in range(BYTE_VALUES)
    )
    return {
        "bytes": size,
        "sha256": hashlib.sha256(sample).hexdigest(),
        "distinct_byte_values": len(counts),
        "shannon_bits_per_byte": entropy,
        "pearson_chi_square": chi_square,
        "chi_square_degrees_of_freedom": BYTE_VALUES - 1,
    }


def synthetic_controls(size: int) -> tuple[dict[str, bytes], str]:
    try:
        from cryptography import __version__
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ImportError as error:
        raise ValueError("running the AES-GCM control requires the cryptography package") from error

    fixture_key = hashlib.sha256(b"VSEC public byte-statistics fixture key v1").digest()
    fixture_nonce = hashlib.sha256(b"VSEC public byte-statistics fixture nonce v1").digest()[:12]
    ciphertext_with_tag = AESGCM(fixture_key).encrypt(fixture_nonce, bytes(size), None)

    block_size = 4096
    independent_blocks = hashlib.shake_256(b"VSEC compressible control v1").digest(size * 2)
    repeated_payload = b"".join(
        independent_blocks[start : start + block_size] * 4
        for start in range(0, len(independent_blocks), block_size)
    )
    compressed_stream = zlib.compress(repeated_payload, level=9)
    if not size <= len(compressed_stream) < len(repeated_payload):
        raise ValueError("compressed fixture must shrink and still fill the comparison window")
    controls = {
        "synthetic_aes_gcm_ciphertext": ciphertext_with_tag[:-16],
        "synthetic_zlib_stream_prefix": compressed_stream[:size],
    }
    return controls, __version__


def historical_sample(path: Path) -> bytes:
    with path.open("rb") as stream:
        data = stream.read(HISTORICAL_SIZE + 1)
    if len(data) != HISTORICAL_SIZE or hashlib.sha256(data).hexdigest() != HISTORICAL_SHA256:
        raise ValueError("historical container size or SHA-256 does not match the recorded input")
    return data[HISTORICAL_HEADER:]


def main() -> None:
    parser = argparse.ArgumentParser(description="Compare byte-frequency statistics on fixed controls.")
    parser.add_argument("--historical", type=Path, help="optional SHA-256-verified historical container")
    arguments = parser.parse_args()
    size = HISTORICAL_SIZE - HISTORICAL_HEADER
    try:
        samples, crypto_version = synthetic_controls(size)
        if arguments.historical:
            samples["historical_ciphertext_region"] = historical_sample(arguments.historical)
    except (OSError, ValueError) as error:
        parser.exit(2, f"{error}\n")
    print(json.dumps({
        "environment": {
            "python": platform.python_version(),
            "cryptography": crypto_version,
            "zlib": zlib.ZLIB_RUNTIME_VERSION,
        },
        "samples": {name: byte_statistics(sample) for name, sample in samples.items()},
    }, indent=2))


if __name__ == "__main__":
    main()
