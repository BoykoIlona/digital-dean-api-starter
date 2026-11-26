"""Реалізація цілісного та поблокового хешування і відстані Геммінга."""
from app.security.hashing.profiles import CHUNK_BYTES, PROFILES, make_hasher


def prepare_operation(algorithm: str, data: bytes, mode: str = "whole"):
    if algorithm not in PROFILES:
        raise ValueError("unknown hash profile")
    if type(data) is not bytes:
        raise TypeError("bytes input required")
    if mode not in ("whole", "chunked"):
        raise ValueError("unsupported hashing mode")
    _ = make_hasher(algorithm)

    if mode == "whole":
        def _run_whole() -> bytes:
            state = make_hasher(algorithm)
            state.update(data)
            return state.digest()
        return _run_whole

    chunks = tuple(data[i:i + CHUNK_BYTES] for i in range(0, len(data), CHUNK_BYTES))

    def _run_chunked() -> bytes:
        state = make_hasher(algorithm)
        for chunk in chunks:
            state.update(chunk)
        return state.digest()

    return _run_chunked


def hash_bytes(algorithm: str, data: bytes, mode: str = "whole") -> bytes:
    return prepare_operation(algorithm, data, mode)()


def hamming_bits(left: bytes, right: bytes) -> int:
    if type(left) is not bytes or type(right) is not bytes:
        raise TypeError("bytes inputs required")
    if len(left) == 0 or len(left) != len(right):
        raise ValueError("equal non-empty byte strings required")
    return sum((a ^ b).bit_count() for a, b in zip(left, right))
