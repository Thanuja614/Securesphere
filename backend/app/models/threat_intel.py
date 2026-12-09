"""Threat Intelligence Indicator and STIX Relationship models."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TenantMixin, TimestampMixin, UUIDMixin


class ThreatIndicator(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Curated or STIX-imported threat indicator with provenance, reliability, and expiry."""

    __tablename__ = "threat_indicators"
    __table_args__ = (
        UniqueConstraint("organization_id", "indicator_type", "value", name="uq_intel_org_type_val"),
    )

    indicator_type: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    value: Mapped[str] = mapped_column(String(512), nullable=False, index=True)
    threat_type: Mapped[str] = mapped_column(String(48), nullable=False, default="malware", index=True)
    confidence_score: Mapped[int] = mapped_column(Integer, nullable=False, default=75)
    reliability: Mapped[str] = mapped_column(String(8), nullable=False, default="B")
    source_name: Mapped[str] = mapped_column(String(120), nullable=False, default="internal")
    tlp: Mapped[str] = mapped_column(String(16), nullable=False, default="AMBER")
    stix_id: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    tags: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    valid_from: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True, index=True)
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True, index=True)


class IndicatorRelationship(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Directed threat context edge connecting two ThreatIndicators."""

    __tablename__ = "indicator_relationships"
    __table_args__ = (
        UniqueConstraint(
            "source_indicator_id",
            "target_indicator_id",
            "relationship_type",
            name="uq_intel_rel_edge",
        ),
    )

    source_indicator_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("threat_indicators.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    target_indicator_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("threat_indicators.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    relationship_type: Mapped[str] = mapped_column(String(48), nullable=False, default="communicates_with")
