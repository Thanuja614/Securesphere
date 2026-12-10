"""Tests for API rate-limiting middleware and expansion list endpoints."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app


def test_rate_limit_middleware_enforces_rpm_and_exempts_health() -> None:
    """Rate limiter returns 429 above limit while keeping health probes exempt."""
    settings = Settings(
        app_env="test",
        database_url="sqlite:///:memory:",
        rate_limit_requests_per_minute=2,
    )
    app = create_app(settings_override=settings)
    with TestClient(app) as client:
        r1 = client.get("/api/v1/health")
        assert r1.status_code == 200
        assert r1.headers["X-RateLimit-Limit"] == "2"
        assert r1.headers["X-RateLimit-Remaining"] == "1"

        r2 = client.get("/api/v1/health")
        assert r2.status_code == 200
        assert r2.headers["X-RateLimit-Remaining"] == "0"

        r3 = client.get("/api/v1/health")
        assert r3.status_code == 429
        assert r3.json()["error"]["code"] == "RATE_LIMIT_EXCEEDED"
        assert r3.headers["Retry-After"] == "60"

        # Health probe remains accessible even when client bucket is exhausted
        live = client.get("/api/v1/health/live")
        assert live.status_code == 200
