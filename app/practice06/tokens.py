"""Strict local HS256 JWT issuer and validator."""
from datetime import datetime, timezone
import re
import secrets
import jwt

from .config import LIFETIME_SECONDS, MAX_TOKEN_CHARS, SecuritySettings

REQUIRED = ("sub", "iss", "aud", "iat", "nbf", "exp", "jti", "token_use")
_REQUIRED_SET = frozenset(REQUIRED)
_HEADER_KEYS = frozenset({"alg", "typ"})
_SUB_PATTERN = re.compile(r"^[1-9][0-9]{0,18}$")
_JTI_PATTERN = re.compile(r"^[0-9a-f]{32}$")
_MAX_SQLITE_ID = 9_223_372_036_854_775_807


class BadToken(ValueError):
    """Never expose the original library error or token to HTTP clients."""


def issue_access_token(user_id: int, settings: SecuritySettings) -> str:
    if type(user_id) is not int or not (1 <= user_id <= _MAX_SQLITE_ID):
        raise ValueError("user_id must be a positive SQLite integer")
    issued_at = int(datetime.now(timezone.utc).timestamp())
    claims = {
        "sub": str(user_id),
        "iss": settings.issuer,
        "aud": settings.audience,
        "iat": issued_at,
        "nbf": issued_at,
        "exp": issued_at + LIFETIME_SECONDS,
        "jti": secrets.token_hex(16),
        "token_use": "access",
    }
    return jwt.encode(claims, settings.key, algorithm="HS256", headers={"typ": "JWT"})


def read_access_token(token: str, settings: SecuritySettings) -> int:
    if type(token) is not str or not (0 < len(token) <= MAX_TOKEN_CHARS):
        raise BadToken("invalid token")
    if not token.isascii() or any(ch.isspace() for ch in token):
        raise BadToken("invalid token")

    try:
        header = jwt.get_unverified_header(token)
        if not isinstance(header, dict) or set(header.keys()) != _HEADER_KEYS:
            raise BadToken("invalid token")
        if header.get("alg") != "HS256" or header.get("typ") != "JWT":
            raise BadToken("invalid token")

        payload = jwt.decode(
            token,
            settings.key,
            algorithms=["HS256"],
            issuer=settings.issuer,
            audience=settings.audience,
            leeway=0,
            options={"require": list(REQUIRED), "strict_aud": True},
        )
    except BadToken:
        raise
    except Exception:
        raise BadToken("invalid token") from None

    if not isinstance(payload, dict) or set(payload.keys()) != _REQUIRED_SET:
        raise BadToken("invalid token")

    sub = payload.get("sub")
    iss = payload.get("iss")
    aud = payload.get("aud")
    iat = payload.get("iat")
    nbf = payload.get("nbf")
    exp = payload.get("exp")
    jti = payload.get("jti")
    token_use = payload.get("token_use")

    if type(iss) is not str or iss != settings.issuer:
        raise BadToken("invalid token")
    if type(aud) is not str or aud != settings.audience:
        raise BadToken("invalid token")
    if type(token_use) is not str or token_use != "access":
        raise BadToken("invalid token")
    if type(jti) is not str or _JTI_PATTERN.fullmatch(jti) is None:
        raise BadToken("invalid token")
    if type(iat) is not int or type(nbf) is not int or type(exp) is not int:
        raise BadToken("invalid token")
    if iat != nbf or (exp - iat) != LIFETIME_SECONDS:
        raise BadToken("invalid token")
    if type(sub) is not str or _SUB_PATTERN.fullmatch(sub) is None:
        raise BadToken("invalid token")

    subject_id = int(sub)
    if not (1 <= subject_id <= _MAX_SQLITE_ID):
        raise BadToken("invalid token")
    return subject_id
