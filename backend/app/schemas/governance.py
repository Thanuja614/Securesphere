"""Pydantic schemas for Compliance Frameworks, Playbooks, and Executive Summary."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

FrameworkCode = Literal["ISO_27001", "NIST_CSF", "CIS_V8", "SOC_2"]
ControlStatus = Literal["implemented", "partial", "gap"]


class ComplianceControlResponse(BaseModel):
    id: uuid.UUID
    framework: str
    control_code: str
    title: str
    category: str
    implementation_status: str
    evidence_summary: str
    owner_email: str


class ComplianceControlUpdate(BaseModel):
    implementation_status: ControlStatus
    evidence_summary: str | None = None
    owner_email: str | None = None


class ComplianceFrameworkSummary(BaseModel):
    framework: str
    total_controls: int
    implemented: int
    partial: int
    gaps: int
    readiness_percent: float
    disclaimer: str = (
        "Internal technical readiness assessment only; does not constitute formal legal "
        "or external audit certification."
    )


class PlaybookCreateRequest(BaseModel):
    name: str = Field(min_length=3, max_length=160)
    description: str = ""
    trigger_type: str = Field(default="manual", max_length=64)
    requires_approval: bool = True
    actions: list[dict[str, Any]] = Field(min_length=1)


class PlaybookResponse(BaseModel):
    id: uuid.UUID
    name: str
    description: str
    trigger_type: str
    requires_approval: bool
    is_enabled: bool
    actions: list[dict[str, Any]]
    execution_count: int
    created_at: datetime


class PlaybookExecutionResponse(BaseModel):
    id: uuid.UUID
    playbook_id: uuid.UUID
    status: str
    triggered_by_email: str
    approved_by_email: str | None = None
    audit_steps: list[dict[str, Any]]
    executed_at: datetime | None = None
    created_at: datetime


class ExecutiveSummaryResponse(BaseModel):
    security_health_score: float
    posture_grade: str
    open_incidents: int
    mean_time_to_resolve_hours: float
    critical_vulnerabilities: int
    compliance_readiness: list[ComplianceFrameworkSummary]
    top_risks: list[str]
    generated_at: datetime
