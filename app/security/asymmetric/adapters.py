"""Криптографічні адаптери для RSA-OAEP, навчального гібрида RSA/AES та HPKE."""
import secrets
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, x25519
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.hpke import AEAD, KDF, KEM, Suite
from app.security.asymmetric.profiles import CONTEXT, KEY_PROFILES, PROFILES, oaep_max_bytes


class DecryptionError(ValueError):
    """Єдина безпечна помилка відхилення криптографічного повідомлення."""


def _oaep_padding(context: bytes) -> padding.OAEP:
    return padding.OAEP(
        mgf=padding.MGF1(hashes.SHA256()),
        algorithm=hashes.SHA256(),
        label=context,
    )


def _validate_key(key_profile: str, key: object, is_private: bool) -> None:
    if key_profile == "rsa-2048":
        cls = rsa.RSAPrivateKey if is_private else rsa.RSAPublicKey
        if not isinstance(key, cls) or key.key_size != 2048:
            raise ValueError("RSA-2048 key required")
    elif key_profile == "rsa-3072":
        cls = rsa.RSAPrivateKey if is_private else rsa.RSAPublicKey
        if not isinstance(key, cls) or key.key_size != 3072:
            raise ValueError("RSA-3072 key required")
    elif key_profile == "x25519":
        cls = x25519.X25519PrivateKey if is_private else x25519.X25519PublicKey
        if not isinstance(key, cls):
            raise ValueError("X25519 key required")
    elif key_profile == "p256":
        cls = ec.EllipticCurvePrivateKey if is_private else ec.EllipticCurvePublicKey
        if not isinstance(key, cls) or not isinstance(key.curve, ec.SECP256R1):
            raise ValueError("P-256 key required")
    else:
        raise ValueError("unsupported key profile")


def generate_keypair(key_profile: str) -> tuple[object, object]:
    if key_profile not in KEY_PROFILES:
        raise ValueError("unsupported key profile")
    if key_profile == "rsa-2048":
        priv = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    elif key_profile == "rsa-3072":
        priv = rsa.generate_private_key(public_exponent=65537, key_size=3072)
    elif key_profile == "x25519":
        priv = x25519.X25519PrivateKey.generate()
    else:
        priv = ec.generate_private_key(ec.SECP256R1())
    return priv, priv.public_key()


def encrypt(profile: str, public: object, message: bytes, *, context: bytes = CONTEXT) -> bytes:
    if profile not in PROFILES or not isinstance(message, bytes) or not isinstance(context, bytes):
        raise ValueError("invalid encryption arguments")
    spec = PROFILES[profile]
    _validate_key(spec.key_profile, public, is_private=False)
    if profile in ("rsa2048-oaep", "rsa3072-oaep"):
        bits = 2048 if profile == "rsa2048-oaep" else 3072
        if len(message) > oaep_max_bytes(bits):
            raise ValueError("message exceeds OAEP limit")
        return public.encrypt(message, _oaep_padding(context))
    if profile == "rsa3072-oaep-aes256gcm":
        aes_key = AESGCM.generate_key(bit_length=256)
        nonce = secrets.token_bytes(12)
        return public.encrypt(aes_key, _oaep_padding(context)) + nonce + AESGCM(aes_key).encrypt(nonce, message, context)
    kem = KEM.X25519 if profile == "hpke-x25519-aes256gcm" else KEM.P256
    return Suite(kem, KDF.HKDF_SHA256, AEAD.AES_256_GCM).encrypt(message, public, info=context)


def _decrypt(profile: str, private: object, envelope: bytes, context: bytes) -> bytes:
    if not isinstance(envelope, bytes) or not isinstance(context, bytes):
        raise ValueError("invalid decryption arguments")
    spec = PROFILES[profile]
    _validate_key(spec.key_profile, private, is_private=True)
    if profile in ("rsa2048-oaep", "rsa3072-oaep"):
        expected_len = 256 if profile == "rsa2048-oaep" else 384
        if len(envelope) != expected_len:
            raise ValueError("invalid RSA envelope length")
        return private.decrypt(envelope, _oaep_padding(context))
    if profile == "rsa3072-oaep-aes256gcm":
        if len(envelope) < 412:
            raise ValueError("truncated hybrid envelope")
        aes_key = private.decrypt(envelope[:384], _oaep_padding(context))
        return AESGCM(aes_key).decrypt(envelope[384:396], envelope[396:], context)
    min_len = 48 if profile == "hpke-x25519-aes256gcm" else 81
    if len(envelope) < min_len:
        raise ValueError("truncated HPKE envelope")
    kem = KEM.X25519 if profile == "hpke-x25519-aes256gcm" else KEM.P256
    return Suite(kem, KDF.HKDF_SHA256, AEAD.AES_256_GCM).decrypt(envelope, private, info=context)


def decrypt(profile: str, private: object, envelope: bytes, *, context: bytes = CONTEXT) -> bytes:
    if profile not in PROFILES:
        raise ValueError("unsupported encryption profile")
    try:
        return _decrypt(profile, private, envelope, context)
    except (InvalidTag, ValueError, TypeError) as exc:
        raise DecryptionError("decryption rejected") from exc
