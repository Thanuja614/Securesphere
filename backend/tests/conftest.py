"""Shared pytest fixtures for SecureSphere backend tests."""

from __future__ import annotations

import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings
from app.main import create_app


@pytest.fixture()
def test_settings() -> Settings:
    """Return isolated test settings."""
    return Settings(
        app_env="test",
        database_url="sqlite:///./test_securesphere.db",
        secret_key="test-secret-key-at-least-32-characters-long",
        cors_origins=["http://localhost:5173"],
    )


@pytest.fixture()
def client(test_settings: Settings) -> TestClient:
    """Return a FastAPI TestClient wired with isolated settings."""
    app = create_app(settings_override=test_settings)
    with TestClient(app) as test_client:
        yield test_client
