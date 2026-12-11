"""Cryptographic Bearer token and download URL signing helpers."""

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from fastapi import status
from app.exceptions import ApiError

TOKEN_VERSION = "v1"


@dataclass(frozen=True)
class AuthenticatedPrincipal:
    """Verified identity claims extracted from a Bearer access token."""

    user_id: str
    scopes: frozenset[str]
    clearance: int
    jti: str
    exp: int


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64url_decode(encoded: str) -> bytes:
    padding = "=" * (-len(encoded) % 4)
    return base64.urlsafe_b64decode((encoded + padding).encode("ascii"))


def _compute_hmac(message: str, secret: str) -> str:
    digest = hmac.new(
        secret.encode("utf-8"),
        message.encode("utf-8"),
        hashlib.sha256,
    ).digest()
    return _b64url_encode(digest)


def create_access_token(
    user_id: str,
    scopes: list[str],
    clearance: int,
    secret: str,
    ttl_seconds: int = 3600,
    jti: str | None = None,
    issued_at: int | None = None,
) -> str:
    """Create an HMAC-SHA256 signed Bearer token for a user identity."""
    now = int(time.time()) if issued_at is None else issued_at
    payload = {
        "sub": user_id,
        "scopes": list(scopes),
        "clearance": clearance,
        "iat": now,
        "exp": now + ttl_seconds,
        "jti": jti or f"tok_{secrets.token_hex(8)}",
    }
    encoded_payload = _b64url_encode(
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    signing_input = f"{TOKEN_VERSION}.{encoded_payload}"
    signature = _compute_hmac(signing_input, secret)
    return f"{signing_input}.{signature}"


def verify_access_token(
    token: str, secret: str, now: int | None = None
) -> AuthenticatedPrincipal:
    """Verify an HMAC-SHA256 signed Bearer token and return its claims."""
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != TOKEN_VERSION:
        raise ApiError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="INVALID_TOKEN",
            message="Malformed authentication token.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    signing_input = f"{parts[0]}.{parts[1]}"
    expected_sig = _compute_hmac(signing_input, secret)
    if not hmac.compare_digest(parts[2], expected_sig):
        raise ApiError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="INVALID_TOKEN",
            message="Authentication token signature verification failed.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    try:
        payload = json.loads(_b64url_decode(parts[1]).decode("utf-8"))
    except Exception as exc:
        raise ApiError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="INVALID_TOKEN",
            message="Authentication token payload could not be decoded.",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    if not isinstance(payload, dict):
        raise ApiError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="INVALID_TOKEN",
            message="Authentication token payload is invalid.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    sub = payload.get("sub")
    scopes = payload.get("scopes")
    clearance = payload.get("clearance")
    exp = payload.get("exp")
    iat = payload.get("iat")
    jti = payload.get("jti")

    if (
        not isinstance(sub, str)
        or not sub
        or not isinstance(scopes, list)
        or not all(isinstance(s, str) for s in scopes)
        or not isinstance(clearance, int)
        or isinstance(clearance, bool)
        or not isinstance(exp, int)
        or not isinstance(iat, int)
        or not isinstance(jti, str)
    ):
        raise ApiError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="INVALID_TOKEN",
            message="Authentication token is missing required claims.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    current_time = int(time.time()) if now is None else now
    if iat > current_time + 30:
        raise ApiError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="INVALID_TOKEN",
            message="Authentication token issue timestamp is in the future.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if exp <= current_time:
        raise ApiError(
            status_code=status.HTTP_401_UNAUTHORIZED,
            code="TOKEN_EXPIRED",
            message="Authentication token has expired.",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return AuthenticatedPrincipal(
        user_id=sub,
        scopes=frozenset(scopes),
        clearance=clearance,
        jti=jti,
        exp=exp,
    )


def sign_download_grant(
    grant_id: str,
    user_id: str,
    file_id: str,
    expires_epoch: int,
    secret: str,
) -> str:
    """Sign a download grant URL payload using HMAC-SHA256."""
    canonical = f"{grant_id}:{user_id}:{file_id}:{expires_epoch}"
    return _compute_hmac(canonical, secret)


def verify_download_signature(
    grant_id: str,
    user_id: str,
    file_id: str,
    expires_epoch: int,
    signature: str,
    secret: str,
) -> bool:
    """Verify a download grant URL signature in constant time."""
    expected = sign_download_grant(grant_id, user_id, file_id, expires_epoch, secret)
    return hmac.compare_digest(signature, expected)
