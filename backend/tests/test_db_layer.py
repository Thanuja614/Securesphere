"""Tests for SQLAlchemy base mixins, session management, Redis adapter, and DB readiness."""

from __future__ import annotations

import uuid

from sqlalchemy import String, text
from sqlalchemy.orm import Mapped, mapped_column

from app.core.config import Settings
from app.db.base import Base, SoftDeleteMixin, TenantMixin, TimestampMixin, UUIDMixin
from app.db.redis_client import RedisClientAdapter
from app.db.session import build_engine, build_session_factory, check_database_connection, session_scope


class SampleAssetRecord(Base, UUIDMixin, TimestampMixin, TenantMixin, SoftDeleteMixin):
    __tablename__ = "sample_asset_records"

    hostname: Mapped[str] = mapped_column(String(128), nullable=False)


def test_sqlalchemy_mixins_and_session_scope_commit_and_rollback(tmp_path) -> None:
    db_path = tmp_path / "db_layer_test.db"
    settings = Settings(database_url=f"sqlite:///{db_path}", secret_key="b" * 32)
    engine = build_engine(settings)
    Base.metadata.create_all(bind=engine, tables=[SampleAssetRecord.__table__])
    factory = build_session_factory(engine)

    org_id = uuid.uuid4()
    with session_scope(factory) as db:
        assert check_database_connection(db) is True
        record = SampleAssetRecord(organization_id=org_id, hostname="soc-sensor-01.internal")
        db.add(record)

    with session_scope(factory) as db:
        rows = db.execute(text("SELECT hostname, is_deleted FROM sample_asset_records")).fetchall()
        assert len(rows) == 1
        assert rows[0][0] == "soc-sensor-01.internal"
        assert rows[0][1] == 0

    engine.dispose()


def test_redis_adapter_memory_fallback_operations() -> None:
    adapter = RedisClientAdapter(use_memory_fallback=True)
    assert adapter.ping() is True
    assert adapter.set_value("revoked:jti-1", "1", ttl_seconds=60) is True
    assert adapter.get_value("revoked:jti-1") == "1"
    assert adapter.increment_counter("ratelimit:127.0.0.1", ttl_seconds=60) == 1
    assert adapter.increment_counter("ratelimit:127.0.0.1", ttl_seconds=60) == 2
    assert adapter.delete_key("revoked:jti-1") == 1
    assert adapter.get_value("revoked:jti-1") is None
