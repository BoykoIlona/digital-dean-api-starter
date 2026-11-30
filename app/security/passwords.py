"""Fixed educational PBKDF2-HMAC-SHA256 password profile."""
import hashlib
import hmac
import secrets

ALGORITHM = "pbkdf2_sha256"
ITERATIONS = 600_000
SALT_BYTES = 16
DERIVED_BYTES = 32
MIN_PASSWORD_CHARS = 15
MAX_PASSWORD_CHARS = 128
MAX_PASSWORD_BYTES = 512

_HEX_DIGITS = frozenset("0123456789abcdef")
_SALT_HEX_LEN = SALT_BYTES * 2
_HASH_HEX_LEN = DERIVED_BYTES * 2
_MAX_RECORD_LEN = len(ALGORITHM) + 1 + len(str(ITERATIONS)) + 1 + _HASH_HEX_LEN


def password_bytes(password: str, *, registration: bool = False) -> bytes:
    if not isinstance(password, str):
        raise ValueError("password must be text")
    lower_bound = MIN_PASSWORD_CHARS if registration else 1
    if not lower_bound <= len(password) <= MAX_PASSWORD_CHARS or "\x00" in password:
        raise ValueError("password length or characters invalid")
    try:
        encoded = password.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise ValueError("password encoding invalid") from exc
    if len(encoded) > MAX_PASSWORD_BYTES:
        raise ValueError("password byte length invalid")
    return encoded


def _is_lower_hex(token: str, expected_len: int) -> bool:
    return len(token) == expected_len and all(ch in _HEX_DIGITS for ch in token)


def make_password_record(password: str) -> tuple[str, str]:
    raw_password = password_bytes(password, registration=True)
    salt = secrets.token_bytes(SALT_BYTES)
    digest = hashlib.pbkdf2_hmac("sha256", raw_password, salt, ITERATIONS, dklen=DERIVED_BYTES)
    return f"{ALGORITHM}${ITERATIONS}${digest.hex()}", salt.hex()


def verify_password(password: str, record: str, salt_hex: str) -> bool:
    if not isinstance(record, str) or not isinstance(salt_hex, str):
        return False
    if len(record) != _MAX_RECORD_LEN or not _is_lower_hex(salt_hex, _SALT_HEX_LEN):
        return False
    parts = record.split("$")
    if len(parts) != 3:
        return False
    algo_part, iter_part, digest_hex = parts
    if algo_part != ALGORITHM or iter_part != str(ITERATIONS):
        return False
    if not _is_lower_hex(digest_hex, _HASH_HEX_LEN):
        return False
    try:
        raw_password = password_bytes(password, registration=False)
        salt = bytes.fromhex(salt_hex)
        expected_digest = bytes.fromhex(digest_hex)
    except ValueError:
        return False
    actual_digest = hashlib.pbkdf2_hmac("sha256", raw_password, salt, ITERATIONS, dklen=DERIVED_BYTES)
    return hmac.compare_digest(actual_digest, expected_digest)
