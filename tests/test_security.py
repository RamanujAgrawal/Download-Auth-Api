"""Unit tests for cryptographic token verification, URL signing, and config validation."""

import secrets
import time
import pytest
from pydantic import ValidationError
from app.config import Settings
from app.exceptions import ApiError
from app.security import (
    create_access_token,
    sign_download_grant,
    verify_access_token,
    verify_download_signature,
)


def test_access_token_roundtrip_and_tamper_detection() -> None:
    secret = secrets.token_hex(32)
    token = create_access_token(
        user_id="usr_alice",
        scopes=["public:read", "reports:read"],
        clearance=2,
        secret=secret,
        ttl_seconds=600,
    )
    principal = verify_access_token(token, secret)
    assert principal.user_id == "usr_alice"
    assert "reports:read" in principal.scopes
    assert principal.clearance == 2

    parts = token.split(".")
    tampered_sig = f"{parts[0]}.{parts[1]}.{'A' * len(parts[2])}"
    with pytest.raises(ApiError) as exc_info:
        verify_access_token(tampered_sig, secret)
    assert exc_info.value.code == "INVALID_TOKEN"
    assert exc_info.value.status_code == 401


def test_expired_access_token_is_rejected() -> None:
    secret = secrets.token_hex(32)
    past = int(time.time()) - 120
    token = create_access_token(
        user_id="usr_alice",
        scopes=["reports:read"],
        clearance=2,
        secret=secret,
        ttl_seconds=60,
        issued_at=past,
    )
    with pytest.raises(ApiError) as exc_info:
        verify_access_token(token, secret)
    assert exc_info.value.code == "TOKEN_EXPIRED"
    assert exc_info.value.status_code == 401


def test_download_signature_rejects_tampered_fields() -> None:
    secret = secrets.token_hex(32)
    expires = int(time.time()) + 300
    sig = sign_download_grant("grt_01", "usr_alice", "file_q4_financials", expires, secret)

    assert verify_download_signature("grt_01", "usr_alice", "file_q4_financials", expires, sig, secret)
    assert not verify_download_signature("grt_01", "usr_bob", "file_q4_financials", expires, sig, secret)
    assert not verify_download_signature("grt_01", "usr_alice", "file_board_strategy", expires, sig, secret)
    assert not verify_download_signature("grt_01", "usr_alice", "file_q4_financials", expires + 1, sig, secret)


def test_settings_reject_placeholder_secrets(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("AUTH_TOKEN_SECRET", "replace-with-secure-random-auth-token-secret")
    monkeypatch.setenv("DOWNLOAD_SIGNING_SECRET", secrets.token_hex(32))
    with pytest.raises(ValidationError):
        Settings(_env_file=None)
