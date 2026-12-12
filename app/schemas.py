"""Pydantic request, response, and error schemas for the Download Authorization API."""

from enum import Enum
from typing import Any
from pydantic import BaseModel, ConfigDict, Field


class DownloadPurpose(str, Enum):
    """Allowed operational purposes for requesting a file download."""

    VIEW = "view"
    EXPORT = "export"
    BACKUP = "backup"


class DownloadAuthorizeRequest(BaseModel):
    """Request payload for authorizing a file download."""

    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    file_id: str = Field(
        ...,
        min_length=3,
        max_length=64,
        pattern=r"^[a-zA-Z0-9_-]+$",
        description="Unique identifier of the requested file.",
        examples=["file_q4_report"],
    )
    purpose: DownloadPurpose = Field(
        default=DownloadPurpose.VIEW,
        description="Declared download intent for auditing.",
    )
    idempotency_key: str | None = Field(
        default=None,
        min_length=8,
        max_length=64,
        pattern=r"^[a-zA-Z0-9_-]+$",
        description="Optional client-supplied idempotency key for safe retries.",
        examples=["req-retry-20261211-001"],
    )


class DownloadAuthorizeResponse(BaseModel):
    """Success response returned when a download request is authorized."""

    authorized: bool = True
    grant_id: str
    file_id: str
    filename: str
    content_type: str
    size_bytes: int
    download_url: str
    expires_at: str
    ttl_seconds: int
    remaining_quota: int
    idempotent_replay: bool
    request_id: str


class FileMetadata(BaseModel):
    """Sanitized file catalog entry (internal storage keys are never exposed)."""

    file_id: str
    filename: str
    content_type: str
    size_bytes: int
    required_scope: str
    min_clearance: int
    status: str
    max_downloads_per_user: int


class FileListResponse(BaseModel):
    """Response listing available file catalog metadata."""

    files: list[FileMetadata]
    count: int


class AuditLogEntry(BaseModel):
    """Single persisted authorization or download audit log entry."""

    id: int
    request_id: str
    user_id: str | None
    file_id: str | None
    action: str
    decision: str
    reason_code: str
    created_at: str


class AuditLogListResponse(BaseModel):
    """Response listing audit trail entries."""

    logs: list[AuditLogEntry]
    count: int


class HealthResponse(BaseModel):
    """Service health status response."""

    status: str
    service: str
    database: str


class ErrorDetail(BaseModel):
    """Field-level or contextual error detail."""

    field: str | None = None
    reason: str
    type: str | None = None


class ErrorBody(BaseModel):
    """Standardized error envelope body."""

    code: str
    message: str
    request_id: str
    details: list[dict[str, Any]] = Field(default_factory=list)


class ErrorResponse(BaseModel):
    """Top-level error response returned by all failure paths."""

    error: ErrorBody


class DemoPersona(str, Enum):
    """Fixed simulated client personas for the public sandbox console."""

    ALICE = "alice"
    ALICE_NO_SCOPE = "alice_no_scope"
    BOB = "bob"
    CAROL = "carol"
    DAVE = "dave"
    EXPIRED_ALICE = "expired_alice"


class DemoTokenRequest(BaseModel):
    """Request to mint a simulated Bearer token for a predefined sandbox persona."""

    model_config = ConfigDict(extra="forbid")

    persona: DemoPersona


class DemoTokenResponse(BaseModel):
    """Simulated Bearer token response for interactive prototype testing."""

    persona: DemoPersona
    user_id: str
    scopes: list[str]
    clearance: int
    token: str
