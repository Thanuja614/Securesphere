"""Incident Response, Task, Timeline, and Evidence relational models."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import JSON, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint, Uuid
from sqlalchemy.orm import Mapped, mapped_column, relationship

from app.db.base import Base, TenantMixin, TimestampMixin, UUIDMixin


class Incident(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Security incident record tracking response lifecycle, ownership, and post-mortem."""

    __tablename__ = "incidents"
    __table_args__ = (UniqueConstraint("organization_id", "incident_number", name="uq_incidents_org_num"),)

    incident_number: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    title: Mapped[str] = mapped_column(String(220), nullable=False)
    summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    classification: Mapped[str] = mapped_column(String(64), nullable=False, default="unauthorized_access")
    severity: Mapped[str] = mapped_column(String(16), nullable=False, default="medium", index=True)
    status: Mapped[str] = mapped_column(String(32), nullable=False, default="new", index=True)
    escalation_level: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    owner_user_id: Mapped[uuid.UUID | None] = mapped_column(Uuid(as_uuid=True), nullable=True, index=True)
    sla_due_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    resolved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    root_cause: Mapped[str | None] = mapped_column(Text, nullable=True)
    lessons_learned: Mapped[str | None] = mapped_column(Text, nullable=True)
    affected_asset_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)
    linked_alert_ids: Mapped[list[str]] = mapped_column(JSON, nullable=False, default=list)

    tasks: Mapped[list[IncidentTask]] = relationship(
        back_populates="incident",
        cascade="all, delete-orphan",
    )
    timeline_entries: Mapped[list[IncidentTimelineEntry]] = relationship(
        back_populates="incident",
        cascade="all, delete-orphan",
        order_by="IncidentTimelineEntry.occurred_at",
    )
    evidence_items: Mapped[list[IncidentEvidence]] = relationship(
        back_populates="incident",
        cascade="all, delete-orphan",
    )


class IncidentTask(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Actionable response task inside an incident containment/eradication checklist."""

    __tablename__ = "incident_tasks"

    incident_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    title: Mapped[str] = mapped_column(String(200), nullable=False)
    assignee_email: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="pending")
    completed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)

    incident: Mapped[Incident] = relationship(back_populates="tasks")


class IncidentTimelineEntry(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Chronological investigation event or analyst note attached to an incident."""

    __tablename__ = "incident_timeline_entries"

    incident_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    entry_type: Mapped[str] = mapped_column(String(32), nullable=False, default="note")
    actor_email: Mapped[str] = mapped_column(String(255), nullable=False, default="system")
    summary: Mapped[str] = mapped_column(Text, nullable=False)
    details: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    occurred_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False, index=True)

    incident: Mapped[Incident] = relationship(back_populates="timeline_entries")


class IncidentEvidence(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Immutable evidence reference attached to an active investigation."""

    __tablename__ = "incident_evidence"

    incident_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("incidents.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    evidence_type: Mapped[str] = mapped_column(String(48), nullable=False, default="log_snapshot")
    reference_uri: Mapped[str] = mapped_column(String(255), nullable=False)
    sha256_hash: Mapped[str | None] = mapped_column(String(64), nullable=True)
    collected_by_email: Mapped[str] = mapped_column(String(255), nullable=False)
    notes: Mapped[str | None] = mapped_column(Text, nullable=True)

    incident: Mapped[Incident] = relationship(back_populates="evidence_items")
