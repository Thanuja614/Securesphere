"""Detection Rule and Security Alert relational models."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (
    JSON,
    Boolean,
    DateTime,
    Float,
    ForeignKey,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
)
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TenantMixin, TimestampMixin, UUIDMixin


class DetectionRule(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Configurable Sigma-compatible or threshold-based defensive detection rule."""

    __tablename__ = "detection_rules"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_detection_rules_org_name"),)

    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    rule_type: Mapped[str] = mapped_column(String(32), nullable=False, default="sigma")
    sigma_yaml: Mapped[str | None] = mapped_column(Text, nullable=True)
    detection_logic: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="medium", index=True)
    mitre_tactic: Mapped[str | None] = mapped_column(String(80), nullable=True)
    mitre_technique: Mapped[str | None] = mapped_column(String(64), nullable=True)
    is_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)
    trigger_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    false_positive_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class SecurityAlert(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Deduplicated, explainable security alert generated from detection rules or ML engines."""

    __tablename__ = "security_alerts"

    rule_id: Mapped[uuid.UUID | None] = mapped_column(
        ForeignKey("detection_rules.id", ondelete="SET NULL"),
        nullable=True,
        index=True,
    )
    asset_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True, index=True)
    assigned_to_user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid(as_uuid=True),
        nullable=True,
        index=True,
    )
    title: Mapped[str] = mapped_column(String(220), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="medium", index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="open", index=True)
    fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    priority_score: Mapped[float] = mapped_column(Float, nullable=False, default=50.0, index=True)
    event_count: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    explanation: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    evidence_event_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
