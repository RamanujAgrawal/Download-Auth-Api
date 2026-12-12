"""FastAPI application entrypoint and HTTP route definitions."""

from contextlib import asynccontextmanager
import secrets
import time
from typing import Annotated, AsyncIterator
from fastapi import Depends, FastAPI, Header, Query, Request, status
from fastapi.responses import HTMLResponse, Response
from app.config import Settings, get_settings
from app.console import CONSOLE_HTML
from app.database import db_session, init_db
from app.exceptions import ApiError, register_exception_handlers
from app.schemas import (
    AuditLogListResponse,
    DemoPersona,
    DemoTokenRequest,
    DemoTokenResponse,
    DownloadAuthorizeRequest,
    DownloadAuthorizeResponse,
    ErrorResponse,
    FileListResponse,
    HealthResponse,
)
from app.security import AuthenticatedPrincipal, create_access_token, verify_access_token
from app.service import (
    authorize_download,
    list_audit_logs,
    list_catalog_files,
    redeem_download,
)

DEMO_PERSONAS: dict[DemoPersona, tuple[str, list[str], int, int, int | None]] = {
    DemoPersona.ALICE: ("usr_alice", ["public:read", "reports:read"], 2, 3600, None),
    DemoPersona.ALICE_NO_SCOPE: ("usr_alice", ["public:read"], 2, 3600, None),
    DemoPersona.BOB: ("usr_bob", ["public:read", "reports:read"], 2, 3600, None),
    DemoPersona.CAROL: (
        "usr_carol",
        ["public:read", "reports:read", "executive:read", "audit:read"],
        3,
        3600,
        None,
    ),
    DemoPersona.DAVE: ("usr_dave_suspended", ["public:read", "reports:read"], 2, 3600, None),
    DemoPersona.EXPIRED_ALICE: ("usr_alice", ["public:read", "reports:read"], 2, 60, -120),
}


def create_app(settings_override: Settings | None = None) -> FastAPI:
    """Create and configure a FastAPI application instance."""

    def resolve_settings() -> Settings:
        return settings_override if settings_override is not None else get_settings()

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        init_db(resolve_settings().database_url, seed=True)
        yield

    application = FastAPI(
        title="Download Authorization API",
        version="1.0.0",
        description=(
            "Standalone backend prototype that evaluates download authorization policies, "
            "rejects unauthorized file requests, issues short-lived signed download grants, "
            "and persists audit logs in SQLite."
        ),
        lifespan=lifespan,
        responses={
            401: {"model": ErrorResponse},
            403: {"model": ErrorResponse},
            404: {"model": ErrorResponse},
            409: {"model": ErrorResponse},
            410: {"model": ErrorResponse},
            422: {"model": ErrorResponse},
            429: {"model": ErrorResponse},
        },
    )

    register_exception_handlers(application)

    @application.middleware("http")
    async def attach_request_id(request: Request, call_next):
        incoming_id = request.headers.get("X-Request-Id", "").strip()
        request_id = incoming_id if incoming_id else f"req_{secrets.token_hex(8)}"
        request.state.request_id = request_id
        response = await call_next(request)
        response.headers["X-Request-Id"] = request_id
        return response

    def get_current_principal(
        authorization: Annotated[str | None, Header()] = None,
        settings: Settings = Depends(resolve_settings),
    ) -> AuthenticatedPrincipal:
        if authorization is None or not authorization.strip():
            raise ApiError(
                status_code=status.HTTP_401_UNAUTHORIZED,
                code="UNAUTHORIZED",
                message="Missing Authorization header.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        scheme, _, token = authorization.strip().partition(" ")
        if scheme.lower() != "bearer" or not token:
            raise ApiError(
                status_code=status.HTTP_401_UNAUTHORIZED,
                code="UNAUTHORIZED",
                message="Authorization header must use Bearer token scheme.",
                headers={"WWW-Authenticate": "Bearer"},
            )
        return verify_access_token(token.strip(), settings.auth_token_secret)

    @application.get("/", response_class=HTMLResponse, include_in_schema=False)
    def prototype_console() -> HTMLResponse:
        return HTMLResponse(content=CONSOLE_HTML)

    @application.post(
        "/api/v1/demo/token",
        response_model=DemoTokenResponse,
        tags=["Demo Sandbox"],
    )
    def post_demo_token(
        payload: DemoTokenRequest,
        settings: Settings = Depends(resolve_settings),
    ) -> DemoTokenResponse:
        if not settings.enable_demo_console:
            raise ApiError(
                status_code=status.HTTP_404_NOT_FOUND,
                code="DEMO_DISABLED",
                message="Simulated demo token helper is disabled in this environment.",
            )
        user_id, scopes, clearance, ttl, offset = DEMO_PERSONAS[payload.persona]
        issued_at = int(time.time()) + offset if offset is not None else None
        token = create_access_token(
            user_id=user_id,
            scopes=scopes,
            clearance=clearance,
            secret=settings.auth_token_secret,
            ttl_seconds=ttl,
            issued_at=issued_at,
        )
        return DemoTokenResponse(
            persona=payload.persona,
            user_id=user_id,
            scopes=scopes,
            clearance=clearance,
            token=token,
        )

    @application.get("/health", response_model=HealthResponse, tags=["System"])
    def health_check(settings: Settings = Depends(resolve_settings)) -> HealthResponse:
        with db_session(settings.database_url) as conn:
            conn.execute("SELECT 1").fetchone()
        return HealthResponse(
            status="ok",
            service=settings.app_name,
            database="connected",
        )

    @application.get("/api/v1/files", response_model=FileListResponse, tags=["Files"])
    def get_files(
        _: AuthenticatedPrincipal = Depends(get_current_principal),
        settings: Settings = Depends(resolve_settings),
    ) -> FileListResponse:
        with db_session(settings.database_url) as conn:
            files = list_catalog_files(conn)
        return FileListResponse(files=files, count=len(files))

    @application.post(
        "/api/v1/downloads/authorize",
        response_model=DownloadAuthorizeResponse,
        tags=["Downloads"],
    )
    def post_authorize_download(
        request: Request,
        payload: DownloadAuthorizeRequest,
        idempotency_key: Annotated[str | None, Header(alias="Idempotency-Key")] = None,
        principal: AuthenticatedPrincipal = Depends(get_current_principal),
        settings: Settings = Depends(resolve_settings),
    ) -> DownloadAuthorizeResponse:
        with db_session(settings.database_url) as conn:
            return authorize_download(
                conn=conn,
                principal=principal,
                payload=payload,
                idempotency_header=idempotency_key,
                request_id=request.state.request_id,
                settings=settings,
            )

    @application.get("/api/v1/downloads/{grant_id}", tags=["Downloads"])
    def get_download_file(
        request: Request,
        grant_id: str,
        expires: int = Query(..., gt=0),
        signature: str = Query(..., min_length=16, max_length=128),
        principal: AuthenticatedPrincipal = Depends(get_current_principal),
        settings: Settings = Depends(resolve_settings),
    ) -> Response:
        with db_session(settings.database_url) as conn:
            filename, content_type, content = redeem_download(
                conn=conn,
                principal=principal,
                grant_id=grant_id,
                expires=expires,
                signature=signature,
                request_id=request.state.request_id,
                settings=settings,
            )
        return Response(
            content=content.encode("utf-8"),
            media_type=content_type,
            headers={
                "Content-Disposition": f'attachment; filename="{filename}"',
                "Cache-Control": "no-store",
            },
        )

    @application.get(
        "/api/v1/audit-logs",
        response_model=AuditLogListResponse,
        tags=["Audit"],
    )
    def get_audit_logs(
        limit: int = Query(default=50, ge=1, le=200),
        principal: AuthenticatedPrincipal = Depends(get_current_principal),
        settings: Settings = Depends(resolve_settings),
    ) -> AuditLogListResponse:
        if "audit:read" not in principal.scopes:
            raise ApiError(
                status_code=status.HTTP_403_FORBIDDEN,
                code="INSUFFICIENT_PERMISSIONS",
                message="Caller requires 'audit:read' scope to inspect audit logs.",
            )
        with db_session(settings.database_url) as conn:
            logs = list_audit_logs(conn, limit=limit)
        return AuditLogListResponse(logs=logs, count=len(logs))

    return application


def get_app() -> FastAPI:
    """Lazy ASGI entrypoint for uvicorn (`uvicorn app.main:get_app --factory`)."""
    return create_app()


app = create_app()
