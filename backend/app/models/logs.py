"""Security Log Source and Normalized Security Event relational models."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TenantMixin, TimestampMixin, UUIDMixin


class LogSource(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Configured security telemetry source with format and retention governance."""

    __tablename__ = "log_sources"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_log_sources_org_name"),)

    name: Mapped[str] = mapped_column(String(120), nullable=False)
    source_type: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    ingestion_format: Mapped[str] = mapped_column(String(24), nullable=False, default="json")
    retention_days: Mapped[int] = mapped_column(Integer, nullable=False, default=90)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    events_ingested: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_event_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class SecurityEvent(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Normalized ECS-aligned security event searchable across SIEM workflows."""

    __tablename__ = "security_events"

    event_timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)
    log_source_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("log_sources.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True, index=True)
    category: Mapped[str] = mapped_column(String(48), nullable=False, default="system", index=True)
    event_action: Mapped[str] = mapped_column(String(96), nullable=False, default="observed", index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="info", index=True)
    outcome: Mapped[str] = mapped_column(String(24), nullable=False, default="unknown", index=True)
    actor_username: Mapped[str | None] = mapped_column(String(160), nullable=True, index=True)
    source_ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    destination_ip: Mapped[str | None] = mapped_column(String(64), nullable=True, index=True)
    destination_port: Mapped[int | None] = mapped_column(Integer, nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(24), nullable=True)
    process_name: Mapped[str | None] = mapped_column(String(160), nullable=True, index=True)
    hostname: Mapped[str | None] = mapped_column(String(255), nullable=True, index=True)
    message: Mapped[str] = mapped_column(Text, nullable=False)
    raw_payload: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    tags: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
