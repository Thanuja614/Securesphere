"""Pydantic schemas for Threat Investigations, Recommendations, and Predictive Risk."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field


class ThreatInvestigationResponse(BaseModel):
    id: uuid.UUID
    investigation_key: str
    title: str
    severity: str
    confidence_score: float
    status: str
    kill_chain_stages: list[str]
    correlated_event_count: int
    timeline: list[dict[str, Any]]
    analyst_notes: str
    first_seen_at: datetime
    last_seen_at: datetime


class InvestigationNoteUpdate(BaseModel):
    status: Literal["open", "in_review", "escalated", "closed"] | None = None
    analyst_notes: str | None = None


class SecurityRecommendationResponse(BaseModel):
    id: uuid.UUID
    category: str
    priority: str
    title: str
    rationale: str
    proposed_action: str
    expected_risk_reduction: float
    status: str
    approved_by_email: str | None = None
    approved_at: datetime | None = None
    evidence_refs: dict[str, Any]
    created_at: datetime


class RecommendationDecisionRequest(BaseModel):
    decision: Literal["approved", "rejected", "executed"]


class RiskForecastResponse(BaseModel):
    current_posture_score: float
    projected_30d_unmitigated: float
    projected_30d_with_remediation: float
    net_posture_gain: float
    pending_recommendations: int = Field(ge=0)
