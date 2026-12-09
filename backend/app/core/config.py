"""Application settings loaded from environment variables."""

from __future__ import annotations

from functools import lru_cache
from typing import Literal

from pydantic import Field, field_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Centralized typed configuration for SecureSphere services."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    app_name: str = "SecureSphere"
    app_env: Literal["development", "test", "staging", "production"] = "development"
    debug: bool = False
    api_v1_prefix: str = "/api/v1"
    log_level: str = "INFO"

    # Security & JWT
    secret_key: str = Field(
        default="dev-only-insecure-change-me-32bytes!",
        min_length=32,
    )
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 30
    refresh_token_expire_days: int = 7
    mfa_issuer_name: str = "SecureSphere"
    max_failed_login_attempts: int = 5
    lockout_duration_minutes: int = 15

    # Databases
    database_url: str = "sqlite:///./securesphere_dev.db"
    db_pool_size: int = 10
    db_max_overflow: int = 20
    redis_url: str = "redis://localhost:6379/0"
    celery_broker_url: str = "redis://localhost:6379/1"
    celery_result_backend: str = "redis://localhost:6379/2"
    mongodb_uri: str = "mongodb://localhost:27017"
    mongodb_db: str = "securesphere_telemetry"

    # CORS & Rate Limiting
    cors_origins: list[str] = Field(
        default_factory=lambda: ["http://localhost:5173", "http://localhost:3000"]
    )
    rate_limit_requests_per_minute: int = 120

    # Defensive Scanning Guardrails
    max_authorized_scan_rate_per_sec: int = 25
    max_file_analysis_bytes: int = 50 * 1024 * 1024

    @field_validator("cors_origins", mode="before")
    @classmethod
    def parse_cors_origins(cls, value: object) -> list[str]:
        """Support comma-separated CORS origins from env vars as well as JSON lists."""
        if isinstance(value, str):
            return [origin.strip() for origin in value.split(",") if origin.strip()]
        if isinstance(value, list):
            return [str(origin).strip() for origin in value if str(origin).strip()]
        return ["http://localhost:5173", "http://localhost:3000"]


@lru_cache
def get_settings() -> Settings:
    """Return cached Settings instance."""
    return Settings()
