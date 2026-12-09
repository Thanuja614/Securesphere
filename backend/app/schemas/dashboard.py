"""Pydantic schemas for SOC Operations Overview Dashboard and Posture Telemetry."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from pydantic import BaseModel


class DashboardOverviewResponse(BaseModel):
    security_health_score: float
    posture_grade: str
    pillar_scores: dict[str, float]
    methodology_notes: list[str]
    total_assets: int
    open_alerts: int
    critical_alerts: int
    open_incidents: int
    open_vulnerabilities: int
    critical_vulnerabilities: int
    total_events: int
    failed_auth_events: int
    alert_severity_distribution: dict[str, int]
    event_category_distribution: dict[str, int]
    recent_activities: list[dict[str, Any]]
    generated_at: datetime
