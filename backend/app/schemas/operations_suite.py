"""Pydantic schemas for Awareness, Policy Lifecycle, DR Readiness, SLA/Cost, Threat Hunting, and KB."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, EmailStr, Field


class AwarenessCampaignCreate(BaseModel):
    title: str = Field(min_length=4, max_length=180)
    campaign_type: Literal["awareness_module", "authorized_phishing_sim"] = "awareness_module"
    target_department: str = Field(default="all", max_length=80)
    authorized_by: str = Field(min_length=2, max_length=160)
    assigned_count: int = Field(default=10, ge=1, le=50_000)


class AwarenessCampaignResponse(BaseModel):
    id: uuid.UUID
    title: str
    campaign_type: str
    target_department: str
    authorized_by: str
    assigned_count: int
    completed_count: int
    reported_count: int
    clicked_count: int
    completion_rate_percent: float = 0.0
    status: str
    created_at: datetime


class TrainingCompletionCreate(BaseModel):
    learner_email: EmailStr
    score_percent: float = Field(default=100.0, ge=0.0, le=100.0)
    phishing_reported: bool = False
    phishing_clicked: bool = False


class TrainingCompletionResponse(BaseModel):
    id: uuid.UUID
    campaign_id: uuid.UUID
    learner_email: str
    score_percent: float
    phishing_reported: bool
    phishing_clicked: bool
    completed_at: datetime


class SecurityPolicyCreate(BaseModel):
    policy_code: str = Field(min_length=2, max_length=48)
    title: str = Field(min_length=4, max_length=200)
    category: str = Field(min_length=2, max_length=64)
    version: str = Field(default="1.0", max_length=24)
    review_cadence_days: int = Field(default=365, ge=30, le=1095)
    retention_days: int = Field(default=365, ge=30, le=3650)
    content_summary: str = ""


class SecurityPolicyResponse(BaseModel):
    id: uuid.UUID
    policy_code: str
    title: str
    category: str
    version: str
    owner_email: str
    approval_status: str
    review_cadence_days: int
    retention_days: int
    next_review_at: datetime | None = None
    content_summary: str
    created_at: datetime


class DisasterRecoveryPlanCreate(BaseModel):
    plan_name: str = Field(min_length=3, max_length=160)
    tier: Literal["tier0", "tier1", "tier2"] = "tier1"
    rto_minutes: int = Field(default=60, ge=1, le=10080)
    rpo_minutes: int = Field(default=15, ge=0, le=10080)
    backup_encrypted: bool = True
    immutable_backup: bool = True
    drill_passed: bool = False
    notes: str = ""


class DisasterRecoveryPlanResponse(BaseModel):
    id: uuid.UUID
    plan_name: str
    tier: str
    rto_minutes: int
    rpo_minutes: int
    backup_encrypted: bool
    immutable_backup: bool
    last_drill_at: datetime | None = None
    drill_passed: bool
    readiness_status: str
    notes: str
    created_at: datetime


class IncidentCostCreate(BaseModel):
    incident_ref: str = Field(min_length=2, max_length=64)
    severity: Literal["critical", "high", "medium", "low"] = "high"
    sla_target_minutes: int = Field(default=240, ge=5, le=43200)
    actual_resolution_minutes: int = Field(default=120, ge=1, le=100800)
    containment_cost_usd: float = Field(default=0.0, ge=0.0)
    downtime_cost_usd: float = Field(default=0.0, ge=0.0)
    recovery_cost_usd: float = Field(default=0.0, ge=0.0)


class IncidentCostResponse(BaseModel):
    id: uuid.UUID
    incident_ref: str
    severity: str
    sla_target_minutes: int
    actual_resolution_minutes: int
    sla_breached: bool
    containment_cost_usd: float
    downtime_cost_usd: float
    recovery_cost_usd: float
    total_cost_usd: float
    created_at: datetime


class ThreatHuntCreate(BaseModel):
    hunt_name: str = Field(min_length=4, max_length=180)
    hypothesis: str = Field(min_length=5)
    query_language: Literal["keyword", "sigma", "sql"] = "keyword"
    query_expression: str = Field(min_length=2, max_length=255)
    mitre_tactic: str = Field(default="Discovery", max_length=64)


class ThreatHuntResponse(BaseModel):
    id: uuid.UUID
    hunt_name: str
    hypothesis: str
    query_language: str
    query_expression: str
    mitre_tactic: str
    findings_count: int
    status: str
    executed_by_email: str
    last_run_at: datetime | None = None
    created_at: datetime


class ThreatHuntExecutionResult(BaseModel):
    hunt: ThreatHuntResponse
    matched_event_ids: list[str]
    matched_summaries: list[str]


class KnowledgeArticleCreate(BaseModel):
    slug: str = Field(min_length=2, max_length=120)
    title: str = Field(min_length=4, max_length=200)
    category: str = Field(min_length=2, max_length=64)
    mitre_technique: str = Field(default="", max_length=48)
    content_markdown: str = Field(min_length=10)
    tags: list[str] = Field(default_factory=list)


class KnowledgeArticleResponse(BaseModel):
    id: uuid.UUID
    slug: str
    title: str
    category: str
    mitre_technique: str
    author_email: str
    content_markdown: str
    tags: list[str]
    published: bool
    created_at: datetime
