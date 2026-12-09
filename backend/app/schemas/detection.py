"""Pydantic schemas for Detection Rules, Sigma Evaluation, and Alert Triage."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

Severity = Literal["critical", "high", "medium", "low", "info"]
AlertStatus = Literal["open", "triaging", "acknowledged", "suppressed", "resolved", "false_positive"]


class DetectionRuleCreate(BaseModel):
    name: str = Field(min_length=3, max_length=160)
    description: str = ""
    rule_type: Literal["sigma", "threshold", "correlation"] = "sigma"
    sigma_yaml: str | None = None
    detection_logic: dict[str, Any] = Field(default_factory=dict)
    severity: Severity = "medium"
    mitre_tactic: str | None = None
    mitre_technique: str | None = None
    is_enabled: bool = True


class DetectionRuleResponse(BaseModel):
    id: uuid.UUID
    name: str
    description: str
    rule_type: str
    sigma_yaml: str | None = None
    detection_logic: dict[str, Any]
    severity: str
    mitre_tactic: str | None = None
    mitre_technique: str | None = None
    is_enabled: bool
    trigger_count: int
    false_positive_count: int
    created_at: datetime


class SecurityAlertResponse(BaseModel):
    id: uuid.UUID
    rule_id: uuid.UUID | None = None
    asset_id: uuid.UUID | None = None
    assigned_to_user_id: uuid.UUID | None = None
    title: str
    description: str
    severity: str
    status: str
    fingerprint: str
    priority_score: float
    event_count: int
    first_seen_at: datetime
    last_seen_at: datetime
    explanation: dict[str, Any]
    evidence_event_ids: list[str]
    created_at: datetime


class AlertTriageRequest(BaseModel):
    status: AlertStatus
    assigned_to_user_id: uuid.UUID | None = None


class BulkAlertTriageRequest(BaseModel):
    alert_ids: list[uuid.UUID] = Field(min_length=1, max_length=100)
    status: AlertStatus
    assigned_to_user_id: uuid.UUID | None = None


class DetectionRunResponse(BaseModel):
    rules_evaluated: int
    events_scanned: int
    alerts_created: int
    alerts_updated: int
