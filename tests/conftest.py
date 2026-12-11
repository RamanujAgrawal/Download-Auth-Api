"""Pytest fixtures providing isolated SQLite databases and ephemeral test secrets."""

import secrets
from pathlib import Path
import pytest
from fastapi.testclient import TestClient
from app.config import Settings
from app.database import init_db
from app.main import create_app
from app.security import create_access_token


@pytest.fixture()
def test_settings(tmp_path: Path) -> Settings:
    """Create isolated per-test Settings with ephemeral runtime-generated secrets."""
    db_file = tmp_path / "test_download_auth.db"
    return Settings(
        APP_NAME="Download Authorization API (Test)",
        APP_ENV="test",
        DATABASE_URL=f"sqlite:///{db_file.as_posix()}",
        AUTH_TOKEN_SECRET=secrets.token_hex(32),
        DOWNLOAD_SIGNING_SECRET=secrets.token_hex(32),
        DOWNLOAD_URL_TTL_SECONDS=300,
        DEFAULT_MAX_DOWNLOADS_PER_USER=3,
    )


@pytest.fixture()
def client(test_settings: Settings) -> TestClient:
    """Provide a FastAPI TestClient backed by a freshly seeded temporary SQLite DB."""
    init_db(test_settings.database_url, seed=True)
    app = create_app(settings_override=test_settings)
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def make_token(test_settings: Settings):
    """Factory fixture to mint Bearer tokens signed with the test secret."""

    def _make(
        user_id: str,
        scopes: list[str],
        clearance: int = 2,
        ttl_seconds: int = 3600,
        issued_at: int | None = None,
    ) -> str:
        return create_access_token(
            user_id=user_id,
            scopes=scopes,
            clearance=clearance,
            secret=test_settings.auth_token_secret,
            ttl_seconds=ttl_seconds,
            issued_at=issued_at,
        )

    return _make
