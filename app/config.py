"""Application configuration loaded strictly from environment variables."""

from functools import lru_cache
import os
from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


def _default_database_url() -> str:
    if os.environ.get("VERCEL"):
        return "sqlite:////tmp/download_auth.db"
    return "sqlite:///./data/download_auth.db"


class Settings(BaseSettings):
    """Runtime settings for the Download Authorization API.

    Secrets must be supplied via environment variables or a local `.env` file
    (never committed to source control).
    """

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=True,
        extra="ignore",
    )

    app_name: str = Field(default="Download Authorization API", alias="APP_NAME")
    app_env: str = Field(default="development", alias="APP_ENV")
    database_url: str = Field(default_factory=_default_database_url, alias="DATABASE_URL")

    auth_token_secret: str = Field(alias="AUTH_TOKEN_SECRET", min_length=16)
    download_signing_secret: str = Field(alias="DOWNLOAD_SIGNING_SECRET", min_length=16)

    download_url_ttl_seconds: int = Field(
        default=300, alias="DOWNLOAD_URL_TTL_SECONDS", ge=30, le=3600
    )
    default_max_downloads_per_user: int = Field(
        default=3, alias="DEFAULT_MAX_DOWNLOADS_PER_USER", ge=1, le=100
    )
    enable_demo_console: bool = Field(default=True, alias="ENABLE_DEMO_CONSOLE")

    @field_validator("auth_token_secret", "download_signing_secret")
    @classmethod
    def reject_placeholder_secrets(cls, value: str) -> str:
        """Prevent accidental startup using unmodified .env.example placeholders."""
        if value.startswith("replace-with-"):
            raise ValueError("Secret environment variable must not use example placeholder value.")
        return value


@lru_cache
def get_settings() -> Settings:
    """Return cached application settings instance."""
    return Settings()
