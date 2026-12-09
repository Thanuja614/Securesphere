"""Shared pytest fixtures for SecureSphere backend tests."""

from __future__ import annotations

from collections.abc import Generator

import pytest
from fastapi.testclient import TestClient
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.db.base import Base
from app.db.session import build_engine, build_session_factory, get_db
from app.main import create_app


@pytest.fixture()
def test_settings(tmp_path) -> Settings:
    """Return isolated test settings backed by a temporary SQLite database."""
    db_file = tmp_path / "test_securesphere.db"
    return Settings(
        app_env="test",
        database_url=f"sqlite:///{db_file}",
        secret_key="test-secret-key-at-least-32-characters-long",
        cors_origins=["http://localhost:5173"],
    )


@pytest.fixture()
def db_session(test_settings: Settings) -> Generator[Session, None, None]:
    """Yield an isolated database session with schema initialized."""
    engine = build_engine(test_settings)
    Base.metadata.create_all(bind=engine)
    session_factory = build_session_factory(engine)
    session = session_factory()
    try:
        yield session
    finally:
        session.close()
        engine.dispose()


@pytest.fixture()
def client(test_settings: Settings, db_session: Session) -> Generator[TestClient, None, None]:
    """Return a FastAPI TestClient wired with isolated settings and DB session."""
    app = create_app(settings_override=test_settings)

    def _override_get_db() -> Generator[Session, None, None]:
        yield db_session

    app.dependency_overrides[get_db] = _override_get_db
    with TestClient(app) as test_client:
        yield test_client
