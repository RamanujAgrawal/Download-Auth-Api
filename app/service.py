"""Core business logic for download authorization, quota, idempotency, and redemption."""

from datetime import datetime, timezone
import re
import secrets
import sqlite3
import time
from fastapi import status
from app.config import Settings
from app.exceptions import ApiError
from app.schemas import (
    AuditLogEntry,
    DownloadAuthorizeRequest,
    DownloadAuthorizeResponse,
    FileMetadata,
)
from app.security import (
    AuthenticatedPrincipal,
    sign_download_grant,
    verify_download_signature,
)

IDEMPOTENCY_PATTERN = re.compile(r"^[a-zA-Z0-9_-]{8,64}$")
GRANT_ID_PATTERN = re.compile(r"^grt_[a-f0-9]{24}$")


def _utc_iso(epoch_seconds: int) -> str:
    return datetime.fromtimestamp(epoch_seconds, tz=timezone.utc).isoformat()


def _record_audit_log(
    conn: sqlite3.Connection,
    request_id: str,
    user_id: str | None,
    file_id: str | None,
    action: str,
    decision: str,
    reason_code: str,
    now_epoch: int,
) -> None:
    conn.execute(
        """
        INSERT INTO audit_logs (request_id, user_id, file_id, action, decision, reason_code, created_at)
        VALUES (?, ?, ?, ?, ?, ?, ?)
        """,
        (request_id, user_id, file_id, action, decision, reason_code, _utc_iso(now_epoch)),
    )


def _resolve_idempotency_key(
    body_key: str | None, header_key: str | None
) -> str | None:
    if header_key is not None:
        header_key = header_key.strip()
        if not IDEMPOTENCY_PATTERN.match(header_key):
            raise ApiError(
                status_code=422,
                code="VALIDATION_ERROR",
                message="Invalid Idempotency-Key header format.",
                details=[
                    {
                        "field": "header.Idempotency-Key",
                        "reason": "Must be 8-64 characters matching ^[a-zA-Z0-9_-]+$",
                    }
                ],
            )
    if body_key and header_key and body_key != header_key:
        raise ApiError(
            status_code=status.HTTP_400_BAD_REQUEST,
            code="IDEMPOTENCY_KEY_MISMATCH",
            message="Idempotency-Key header does not match body idempotency_key.",
        )
    return header_key or body_key


def _count_active_or_redeemed_grants(
    conn: sqlite3.Connection, user_id: str, file_id: str, now_epoch: int
) -> int:
    row = conn.execute(
        """
        SELECT COUNT(*) AS cnt
        FROM download_grants
        WHERE user_id = ?
          AND file_id = ?
          AND (status = 'redeemed' OR (status = 'issued' AND expires_at > ?))
        """,
        (user_id, file_id, now_epoch),
    ).fetchone()
    return int(row["cnt"])


def authorize_download(
    conn: sqlite3.Connection,
    principal: AuthenticatedPrincipal,
    payload: DownloadAuthorizeRequest,
    idempotency_header: str | None,
    request_id: str,
    settings: Settings,
    now: int | None = None,
) -> DownloadAuthorizeResponse:
    """Evaluate all authorization policies and issue a signed download grant."""
    now_epoch = int(time.time()) if now is None else now
    effective_idem_key = _resolve_idempotency_key(
        payload.idempotency_key, idempotency_header
    )

    if effective_idem_key is not None:
        existing_grant = conn.execute(
            """
            SELECT g.*, f.filename, f.content_type, f.size_bytes, f.max_downloads_per_user, f.is_public
            FROM download_grants g
            JOIN files f ON f.file_id = g.file_id
            WHERE g.user_id = ? AND g.idempotency_key = ?
            """,
            (principal.user_id, effective_idem_key),
        ).fetchone()
        if existing_grant is not None:
            if (
                existing_grant["file_id"] != payload.file_id
                or existing_grant["purpose"] != payload.purpose.value
            ):
                _record_audit_log(
                    conn,
                    request_id,
                    principal.user_id,
                    payload.file_id,
                    "AUTHORIZE_DOWNLOAD",
                    "DENY",
                    "IDEMPOTENCY_CONFLICT",
                    now_epoch,
                )
                raise ApiError(
                    status_code=status.HTTP_409_CONFLICT,
                    code="IDEMPOTENCY_CONFLICT",
                    message="Idempotency key was already used for a different download request.",
                )

            used = _count_active_or_redeemed_grants(
                conn, principal.user_id, payload.file_id, now_epoch
            )
            effective_limit = int(existing_grant["max_downloads_per_user"])
            if not existing_grant["is_public"]:
                ent = conn.execute(
                    "SELECT max_downloads FROM entitlements WHERE user_id = ? AND file_id = ?",
                    (principal.user_id, payload.file_id),
                ).fetchone()
                if ent is not None:
                    effective_limit = min(effective_limit, int(ent["max_downloads"]))

            _record_audit_log(
                conn,
                request_id,
                principal.user_id,
                payload.file_id,
                "AUTHORIZE_DOWNLOAD",
                "ALLOW",
                "IDEMPOTENT_REPLAY",
                now_epoch,
            )
            return DownloadAuthorizeResponse(
                authorized=True,
                grant_id=existing_grant["grant_id"],
                file_id=existing_grant["file_id"],
                filename=existing_grant["filename"],
                content_type=existing_grant["content_type"],
                size_bytes=int(existing_grant["size_bytes"]),
                download_url=existing_grant["download_url"],
                expires_at=_utc_iso(int(existing_grant["expires_at"])),
                ttl_seconds=max(0, int(existing_grant["expires_at"]) - now_epoch),
                remaining_quota=max(0, effective_limit - used),
                idempotent_replay=True,
                request_id=request_id,
            )

    user = conn.execute(
        "SELECT user_id, clearance, status FROM users WHERE user_id = ?",
        (principal.user_id,),
    ).fetchone()
    if user is None:
        _record_audit_log(
            conn,
            request_id,
            principal.user_id,
            payload.file_id,
            "AUTHORIZE_DOWNLOAD",
            "DENY",
            "ACCOUNT_NOT_FOUND",
            now_epoch,
        )
        raise ApiError(
            status_code=status.HTTP_403_FORBIDDEN,
            code="ACCOUNT_NOT_FOUND",
            message="Authenticated user account does not exist in directory.",
        )

    if user["status"] != "active":
        _record_audit_log(
            conn,
            request_id,
            principal.user_id,
            payload.file_id,
            "AUTHORIZE_DOWNLOAD",
            "DENY",
            "ACCOUNT_SUSPENDED",
            now_epoch,
        )
        raise ApiError(
            status_code=status.HTTP_403_FORBIDDEN,
            code="ACCOUNT_SUSPENDED",
            message="Account is suspended and not permitted to authorize downloads.",
        )

    file_row = conn.execute(
        "SELECT * FROM files WHERE file_id = ?",
        (payload.file_id,),
    ).fetchone()
    if file_row is None:
        _record_audit_log(
            conn,
            request_id,
            principal.user_id,
            payload.file_id,
            "AUTHORIZE_DOWNLOAD",
            "DENY",
            "FILE_NOT_FOUND",
            now_epoch,
        )
        raise ApiError(
            status_code=status.HTTP_404_NOT_FOUND,
            code="FILE_NOT_FOUND",
            message=f"Requested file '{payload.file_id}' was not found.",
        )

    if file_row["status"] != "active":
        _record_audit_log(
            conn,
            request_id,
            principal.user_id,
            payload.file_id,
            "AUTHORIZE_DOWNLOAD",
            "DENY",
            "FILE_NOT_AVAILABLE",
            now_epoch,
        )
        raise ApiError(
            status_code=status.HTTP_403_FORBIDDEN,
            code="FILE_NOT_AVAILABLE",
            message=f"File '{payload.file_id}' is '{file_row['status']}' and cannot be downloaded.",
        )

    effective_clearance = min(principal.clearance, int(user["clearance"]))
    if (
        file_row["required_scope"] not in principal.scopes
        or effective_clearance < int(file_row["min_clearance"])
    ):
        _record_audit_log(
            conn,
            request_id,
            principal.user_id,
            payload.file_id,
            "AUTHORIZE_DOWNLOAD",
            "DENY",
            "INSUFFICIENT_PERMISSIONS",
            now_epoch,
        )
        raise ApiError(
            status_code=status.HTTP_403_FORBIDDEN,
            code="INSUFFICIENT_PERMISSIONS",
            message="Caller lacks required scope or clearance level for this file.",
        )

    effective_max_downloads = int(file_row["max_downloads_per_user"])
    if not file_row["is_public"]:
        entitlement = conn.execute(
            "SELECT * FROM entitlements WHERE user_id = ? AND file_id = ?",
            (principal.user_id, payload.file_id),
        ).fetchone()
        if entitlement is None:
            _record_audit_log(
                conn,
                request_id,
                principal.user_id,
                payload.file_id,
                "AUTHORIZE_DOWNLOAD",
                "DENY",
                "ACCESS_DENIED",
                now_epoch,
            )
            raise ApiError(
                status_code=status.HTTP_403_FORBIDDEN,
                code="ACCESS_DENIED",
                message="User is not entitled to download the requested file.",
            )
        if entitlement["revoked"]:
            _record_audit_log(
                conn,
                request_id,
                principal.user_id,
                payload.file_id,
                "AUTHORIZE_DOWNLOAD",
                "DENY",
                "ENTITLEMENT_REVOKED",
                now_epoch,
            )
            raise ApiError(
                status_code=status.HTTP_403_FORBIDDEN,
                code="ENTITLEMENT_REVOKED",
                message="User entitlement for this file has been revoked.",
            )
        if entitlement["expires_at"] is not None and int(entitlement["expires_at"]) <= now_epoch:
            _record_audit_log(
                conn,
                request_id,
                principal.user_id,
                payload.file_id,
                "AUTHORIZE_DOWNLOAD",
                "DENY",
                "ENTITLEMENT_EXPIRED",
                now_epoch,
            )
            raise ApiError(
                status_code=status.HTTP_403_FORBIDDEN,
                code="ENTITLEMENT_EXPIRED",
                message="User entitlement for this file has expired.",
            )
        effective_max_downloads = min(
            effective_max_downloads, int(entitlement["max_downloads"])
        )

    used_count = _count_active_or_redeemed_grants(
        conn, principal.user_id, payload.file_id, now_epoch
    )
    if used_count >= effective_max_downloads:
        _record_audit_log(
            conn,
            request_id,
            principal.user_id,
            payload.file_id,
            "AUTHORIZE_DOWNLOAD",
            "DENY",
            "DOWNLOAD_QUOTA_EXCEEDED",
            now_epoch,
        )
        raise ApiError(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            code="DOWNLOAD_QUOTA_EXCEEDED",
            message=(
                f"Download quota ({effective_max_downloads}) reached for file '{payload.file_id}'."
            ),
        )

    grant_id = f"grt_{secrets.token_hex(12)}"
    expires_epoch = now_epoch + settings.download_url_ttl_seconds
    signature = sign_download_grant(
        grant_id=grant_id,
        user_id=principal.user_id,
        file_id=payload.file_id,
        expires_epoch=expires_epoch,
        secret=settings.download_signing_secret,
    )
    download_url = (
        f"/api/v1/downloads/{grant_id}?expires={expires_epoch}&signature={signature}"
    )

    conn.execute(
        """
        INSERT INTO download_grants (
            grant_id, user_id, file_id, purpose, idempotency_key,
            download_url, status, expires_at, created_at
        ) VALUES (?, ?, ?, ?, ?, ?, 'issued', ?, ?)
        """,
        (
            grant_id,
            principal.user_id,
            payload.file_id,
            payload.purpose.value,
            effective_idem_key,
            download_url,
            expires_epoch,
            _utc_iso(now_epoch),
        ),
    )
    _record_audit_log(
        conn,
        request_id,
        principal.user_id,
        payload.file_id,
        "AUTHORIZE_DOWNLOAD",
        "ALLOW",
        "AUTHORIZED",
        now_epoch,
    )

    return DownloadAuthorizeResponse(
        authorized=True,
        grant_id=grant_id,
        file_id=file_row["file_id"],
        filename=file_row["filename"],
        content_type=file_row["content_type"],
        size_bytes=int(file_row["size_bytes"]),
        download_url=download_url,
        expires_at=_utc_iso(expires_epoch),
        ttl_seconds=settings.download_url_ttl_seconds,
        remaining_quota=effective_max_downloads - (used_count + 1),
        idempotent_replay=False,
        request_id=request_id,
    )


def redeem_download(
    conn: sqlite3.Connection,
    principal: AuthenticatedPrincipal,
    grant_id: str,
    expires: int,
    signature: str,
    request_id: str,
    settings: Settings,
    now: int | None = None,
) -> tuple[str, str, str]:
    """Validate a signed download grant and atomically redeem it once."""
    now_epoch = int(time.time()) if now is None else now

    if not GRANT_ID_PATTERN.match(grant_id):
        raise ApiError(
            status_code=422,
            code="VALIDATION_ERROR",
            message="Malformed grant identifier.",
        )

    grant = conn.execute(
        """
        SELECT g.*, f.filename, f.content_type, f.status AS file_status,
               f.simulated_content, u.status AS user_status
        FROM download_grants g
        JOIN files f ON f.file_id = g.file_id
        JOIN users u ON u.user_id = g.user_id
        WHERE g.grant_id = ?
        """,
        (grant_id,),
    ).fetchone()
    if grant is None:
        _record_audit_log(
            conn,
            request_id,
            principal.user_id,
            None,
            "REDEEM_DOWNLOAD",
            "DENY",
            "GRANT_NOT_FOUND",
            now_epoch,
        )
        raise ApiError(
            status_code=status.HTTP_404_NOT_FOUND,
            code="GRANT_NOT_FOUND",
            message="Download grant was not found.",
        )

    if grant["user_id"] != principal.user_id:
        _record_audit_log(
            conn,
            request_id,
            principal.user_id,
            grant["file_id"],
            "REDEEM_DOWNLOAD",
            "DENY",
            "USER_MISMATCH",
            now_epoch,
        )
        raise ApiError(
            status_code=status.HTTP_403_FORBIDDEN,
            code="USER_MISMATCH",
            message="Download grant is bound to a different user.",
        )

    if not verify_download_signature(
        grant_id=grant_id,
        user_id=principal.user_id,
        file_id=grant["file_id"],
        expires_epoch=expires,
        signature=signature,
        secret=settings.download_signing_secret,
    ):
        _record_audit_log(
            conn,
            request_id,
            principal.user_id,
            grant["file_id"],
            "REDEEM_DOWNLOAD",
            "DENY",
            "INVALID_SIGNATURE",
            now_epoch,
        )
        raise ApiError(
            status_code=status.HTTP_403_FORBIDDEN,
            code="INVALID_SIGNATURE",
            message="Download link signature is invalid or has been tampered with.",
        )

    if now_epoch >= expires or now_epoch >= int(grant["expires_at"]):
        _record_audit_log(
            conn,
            request_id,
            principal.user_id,
            grant["file_id"],
            "REDEEM_DOWNLOAD",
            "DENY",
            "DOWNLOAD_LINK_EXPIRED",
            now_epoch,
        )
        raise ApiError(
            status_code=status.HTTP_410_GONE,
            code="DOWNLOAD_LINK_EXPIRED",
            message="Download link has expired.",
        )

    if grant["user_status"] != "active":
        _record_audit_log(
            conn,
            request_id,
            principal.user_id,
            grant["file_id"],
            "REDEEM_DOWNLOAD",
            "DENY",
            "ACCOUNT_SUSPENDED",
            now_epoch,
        )
        raise ApiError(
            status_code=status.HTTP_403_FORBIDDEN,
            code="ACCOUNT_SUSPENDED",
            message="Account is suspended and cannot redeem downloads.",
        )

    if grant["file_status"] != "active":
        _record_audit_log(
            conn,
            request_id,
            principal.user_id,
            grant["file_id"],
            "REDEEM_DOWNLOAD",
            "DENY",
            "FILE_NOT_AVAILABLE",
            now_epoch,
        )
        raise ApiError(
            status_code=status.HTTP_403_FORBIDDEN,
            code="FILE_NOT_AVAILABLE",
            message="Requested file is no longer available for download.",
        )

    updated = conn.execute(
        """
        UPDATE download_grants
        SET status = 'redeemed', redeemed_at = ?
        WHERE grant_id = ? AND status = 'issued'
        """,
        (_utc_iso(now_epoch), grant_id),
    )
    if updated.rowcount == 0:
        _record_audit_log(
            conn,
            request_id,
            principal.user_id,
            grant["file_id"],
            "REDEEM_DOWNLOAD",
            "DENY",
            "GRANT_ALREADY_REDEEMED",
            now_epoch,
        )
        raise ApiError(
            status_code=status.HTTP_409_CONFLICT,
            code="GRANT_ALREADY_REDEEMED",
            message="Download grant has already been redeemed or revoked.",
        )

    _record_audit_log(
        conn,
        request_id,
        principal.user_id,
        grant["file_id"],
        "REDEEM_DOWNLOAD",
        "ALLOW",
        "DOWNLOAD_COMPLETED",
        now_epoch,
    )
    return grant["filename"], grant["content_type"], grant["simulated_content"]


def list_catalog_files(conn: sqlite3.Connection) -> list[FileMetadata]:
    """Return sanitized metadata for all files in the simulated catalog."""
    rows = conn.execute(
        """
        SELECT file_id, filename, content_type, size_bytes, required_scope,
               min_clearance, status, max_downloads_per_user
        FROM files
        ORDER BY file_id ASC
        """
    ).fetchall()
    return [FileMetadata(**dict(row)) for row in rows]


def list_audit_logs(conn: sqlite3.Connection, limit: int = 50) -> list[AuditLogEntry]:
    """Return most recent authorization and redemption audit records."""
    rows = conn.execute(
        """
        SELECT id, request_id, user_id, file_id, action, decision, reason_code, created_at
        FROM audit_logs
        ORDER BY id DESC
        LIMIT ?
        """,
        (limit,),
    ).fetchall()
    return [AuditLogEntry(**dict(row)) for row in rows]
