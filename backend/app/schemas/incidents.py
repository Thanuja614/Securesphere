"""Pydantic contracts for Incident Response, Tasks, Timelines, Evidence, and Escalation."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

IncidentStatus = Literal[
    "new",
    "triage",
    "investigating",
    "contained",
    "eradicated",
    "recovered",
    "closed",
]
Severity = Literal["critical", "high", "medium", "low", "info"]


class IncidentCreateRequest(BaseModel):
    title: str = Field(min_length=4, max_length=220)
    summary: str = ""
    classification: str = Field(default="unauthorized_access", max_length=64)
    severity: Severity = "medium"
    affected_asset_ids: list[str] = Field(default_factory=list)
    linked_alert_ids: list[str] = Field(default_factory=list)


class IncidentUpdateRequest(BaseModel):
    status: IncidentStatus | None = None
    severity: Severity | None = None
    classification: str | None = None
    owner_user_id: uuid.UUID | None = None
    root_cause: str | None = None
    lessons_learned: str | None = None


class IncidentTaskCreate(BaseModel):
    title: str = Field(min_length=2, max_length=200)
    assignee_email: str = ""


class IncidentTaskUpdate(BaseModel):
    status: Literal["pending", "in_progress", "done"]


class IncidentTaskResponse(BaseModel):
    id: uuid.UUID
    incident_id: uuid.UUID
    title: str
    assignee_email: str
    status: str
    completed_at: datetime | None = None
    created_at: datetime


class IncidentTimelineCreate(BaseModel):
    entry_type: Literal["note", "escalation", "evidence", "status_change"] = "note"
    summary: str = Field(min_length=2)
    details: dict[str, Any] = Field(default_factory=dict)


class IncidentTimelineResponse(BaseModel):
    id: uuid.UUID
    entry_type: str
    actor_email: str
    summary: str
    details: dict[str, Any]
    occurred_at: datetime


class IncidentEvidenceCreate(BaseModel):
    evidence_type: Literal["log_snapshot", "file_hash", "pcap_ref", "screenshot", "host_artifact"]
    reference_uri: str = Field(min_length=2, max_length=255)
    sha256_hash: str | None = Field(default=None, max_length=64)
    notes: str | None = None


class IncidentEvidenceResponse(BaseModel):
    id: uuid.UUID
    evidence_type: str
    reference_uri: str
    sha256_hash: str | None = None
    collected_by_email: str
    notes: str | None = None
    created_at: datetime


class IncidentResponse(BaseModel):
    id: uuid.UUID
    incident_number: str
    title: str
    summary: str
    classification: str
    severity: str
    status: str
    escalation_level: int
    owner_user_id: uuid.UUID | None = None
    sla_due_at: datetime | None = None
    resolved_at: datetime | None = None
    root_cause: str | None = None
    lessons_learned: str | None = None
    affected_asset_ids: list[str]
    linked_alert_ids: list[str]
    created_at: datetime


class IncidentDetailResponse(IncidentResponse):
    tasks: list[IncidentTaskResponse]
    timeline_entries: list[IncidentTimelineResponse]
    evidence_items: list[IncidentEvidenceResponse]


class IncidentMetricsResponse(BaseModel):
    total_incidents: int
    open_incidents: int
    closed_incidents: int
    mean_time_to_resolve_hours: float
    by_severity: dict[str, int]
