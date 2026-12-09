"""Compliance Control Mapping and Approval-Gated Automation Playbook models."""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import JSON, Boolean, DateTime, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.db.base import Base, TenantMixin, TimestampMixin, UUIDMixin


class ComplianceControl(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Security control mapping and internal evidence readiness tracking (not legal certification)."""

    __tablename__ = "compliance_controls"
    __table_args__ = (
        UniqueConstraint("organization_id", "framework", "control_code", name="uq_comp_org_fw_code"),
    )

    framework: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    control_code: Mapped[str] = mapped_column(String(48), nullable=False)
    title: Mapped[str] = mapped_column(String(220), nullable=False)
    category: Mapped[str] = mapped_column(String(80), nullable=False, default="Governance")
    implementation_status: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default="partial",
        index=True,
    )
    evidence_summary: Mapped[str] = mapped_column(Text, nullable=False, default="")
    owner_email: Mapped[str] = mapped_column(String(255), nullable=False, default="")


class AutomationPlaybook(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Configurable defensive SOC playbook with optional mandatory human approval gate."""

    __tablename__ = "automation_playbooks"
    __table_args__ = (UniqueConstraint("organization_id", "name", name="uq_playbooks_org_name"),)

    name: Mapped[str] = mapped_column(String(160), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, default="")
    trigger_type: Mapped[str] = mapped_column(String(64), nullable=False, default="manual")
    requires_approval: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    is_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    actions: Mapped[list[dict]] = mapped_column(JSON, nullable=False, default=list)
    execution_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)


class PlaybookExecution(Base, UUIDMixin, TimestampMixin, TenantMixin):
    """Audited execution record for a defensive SOC automation playbook."""

    __tablename__ = "playbook_executions"

    playbook_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("automation_playbooks.id", ondelete="CASCADE"),
        nullable=False,
        index=True,
    )
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="awaiting_approval", index=True)
    triggered_by_email: Mapped[str] = mapped_column(String(255), nullable=False)
    approved_by_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    audit_steps: Mapped[list[dict]] = mapped_column(JSON, nullable=False, default=list)
    executed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
