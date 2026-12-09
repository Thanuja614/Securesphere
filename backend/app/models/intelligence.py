"""Threat Investigation Correlation and Approval-Gated Recommendation models."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import JSON, DateTime, Float, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TenantMixin, TimestampMixin, UUIDMixin


class ThreatInvestigation(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Correlated multi-signal security investigation with chronological timeline."""

    __tablename__ = "threat_investigations"

    investigation_key: Mapped[str] = mapped_column(String(180), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(240), nullable=False)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="high", index=True)
    confidence_score: Mapped[float] = mapped_column(Float, nullable=False, default=75.0)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="open", index=True)
    kill_chain_stages: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    correlated_event_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    timeline: Mapped[list[dict]] = mapped_column(JSON, nullable=False, default=list)
    analyst_notes: Mapped[str] = mapped_column(Text, nullable=False, default="")
    first_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    last_seen_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class SecurityRecommendation(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Evidence-backed defensive recommendation requiring explicit human approval."""

    __tablename__ = "security_recommendations"

    category: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    priority: Mapped[str] = mapped_column(String(16), nullable=False, default="high", index=True)
    title: Mapped[str] = mapped_column(String(220), nullable=False)
    rationale: Mapped[str] = mapped_column(Text, nullable=False)
    proposed_action: Mapped[str] = mapped_column(Text, nullable=False)
    expected_risk_reduction: Mapped[float] = mapped_column(Float, nullable=False, default=10.0)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="proposed", index=True)
    approved_by_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    evidence_refs: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    owner_user_id: Mapped[uuid.UUID | None] = mapped_column(nullable=True)
