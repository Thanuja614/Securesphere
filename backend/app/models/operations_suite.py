"""Enterprise Security Programs: Awareness, Phishing Training, Policy, DR, SLA, Threat Hunting, KB."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import JSON, Boolean, DateTime, Float, ForeignKey, Integer, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TenantMixin, TimestampMixin, UUIDMixin


class AwarenessCampaign(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Security awareness or authorized internal phishing simulation campaign."""

    __tablename__ = "awareness_campaigns"

    title: Mapped[str] = mapped_column(String(180), nullable=False)
    campaign_type: Mapped[str] = mapped_column(
        String(32), nullable=False, default="awareness_module", index=True
    )
    target_department: Mapped[str] = mapped_column(String(80), nullable=False, default="all")
    authorized_by: Mapped[str] = mapped_column(String(160), nullable=False)
    assigned_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    completed_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    reported_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    clicked_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="active", index=True)


class TrainingCompletion(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Individual staff completion or phishing simulation response record."""

    __tablename__ = "training_completions"

    campaign_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("awareness_campaigns.id", ondelete="CASCADE"), nullable=False, index=True
    )
    learner_email: Mapped[str] = mapped_column(String(255), nullable=False, index=True)
    score_percent: Mapped[float] = mapped_column(Float, nullable=False, default=100.0)
    phishing_reported: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    phishing_clicked: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    completed_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class SecurityPolicy(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Enterprise security policy lifecycle and data retention governance record."""

    __tablename__ = "security_policies"

    policy_code: Mapped[str] = mapped_column(String(48), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    version: Mapped[str] = mapped_column(String(24), nullable=False, default="1.0")
    owner_email: Mapped[str] = mapped_column(String(255), nullable=False)
    approval_status: Mapped[str] = mapped_column(String(24), nullable=False, default="draft", index=True)
    review_cadence_days: Mapped[int] = mapped_column(Integer, nullable=False, default=365)
    retention_days: Mapped[int] = mapped_column(Integer, nullable=False, default=365)
    next_review_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    content_summary: Mapped[str] = mapped_column(Text, nullable=False, default="")


class DisasterRecoveryPlan(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Backup security and Disaster Recovery (DR) readiness record."""

    __tablename__ = "disaster_recovery_plans"

    plan_name: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    tier: Mapped[str] = mapped_column(String(32), nullable=False, default="tier1")
    rto_minutes: Mapped[int] = mapped_column(Integer, nullable=False, default=60)
    rpo_minutes: Mapped[int] = mapped_column(Integer, nullable=False, default=15)
    backup_encrypted: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    immutable_backup: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    last_drill_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    drill_passed: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    readiness_status: Mapped[str] = mapped_column(
        String(24), nullable=False, default="needs_drill", index=True
    )
    notes: Mapped[str] = mapped_column(Text, nullable=False, default="")


class IncidentCostRecord(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Security SLA compliance and financial impact breakdown for incidents."""

    __tablename__ = "incident_cost_records"

    incident_ref: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="high")
    sla_target_minutes: Mapped[int] = mapped_column(Integer, nullable=False, default=240)
    actual_resolution_minutes: Mapped[int] = mapped_column(Integer, nullable=False, default=120)
    sla_breached: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False, index=True)
    containment_cost_usd: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    downtime_cost_usd: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    recovery_cost_usd: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)
    total_cost_usd: Mapped[float] = mapped_column(Float, nullable=False, default=0.0)


class ThreatHuntQuery(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Proactive threat hunting hypothesis and defensive telemetry query."""

    __tablename__ = "threat_hunt_queries"

    hunt_name: Mapped[str] = mapped_column(String(180), nullable=False)
    hypothesis: Mapped[str] = mapped_column(Text, nullable=False)
    query_language: Mapped[str] = mapped_column(String(24), nullable=False, default="keyword")
    query_expression: Mapped[str] = mapped_column(String(255), nullable=False)
    mitre_tactic: Mapped[str] = mapped_column(String(64), nullable=False, default="Discovery")
    findings_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="ready", index=True)
    executed_by_email: Mapped[str] = mapped_column(String(255), nullable=False)
    last_run_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class KnowledgeArticle(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Security Knowledge Base runbook and analyst guidance entry."""

    __tablename__ = "knowledge_articles"

    slug: Mapped[str] = mapped_column(String(120), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    category: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    mitre_technique: Mapped[str] = mapped_column(String(48), nullable=False, default="")
    author_email: Mapped[str] = mapped_column(String(255), nullable=False)
    content_markdown: Mapped[str] = mapped_column(Text, nullable=False)
    tags: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    published: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
