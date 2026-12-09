"""Pydantic schemas for Log Sources, Multi-Format Ingestion, Search, and Statistics."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

LogFormat = Literal["json", "csv", "syslog", "cef"]


class LogSourceCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    source_type: str = Field(min_length=2, max_length=48)
    ingestion_format: LogFormat = "json"
    retention_days: int = Field(default=90, ge=1, le=3650)


class LogSourceResponse(BaseModel):
    id: uuid.UUID
    name: str
    source_type: str
    ingestion_format: str
    retention_days: int
    is_active: bool
    events_ingested: int
    last_event_at: datetime | None = None
    created_at: datetime


class LogIngestRequest(BaseModel):
    log_source_id: uuid.UUID | None = None
    log_format: LogFormat = "json"
    raw_payload: str = Field(min_length=1, max_length=2_000_000)


class SecurityEventResponse(BaseModel):
    id: uuid.UUID
    event_timestamp: datetime
    log_source_id: uuid.UUID | None = None
    asset_id: uuid.UUID | None = None
    category: str
    event_action: str
    severity: str
    outcome: str
    actor_username: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    destination_port: int | None = None
    protocol: str | None = None
    process_name: str | None = None
    hostname: str | None = None
    message: str
    raw_payload: dict[str, Any]
    tags: list[str]
    created_at: datetime


class LogIngestResponse(BaseModel):
    ingested_count: int
    categories: dict[str, int]
    events: list[SecurityEventResponse]


class LogStatsResponse(BaseModel):
    total_events: int
    by_severity: dict[str, int]
    by_category: dict[str, int]
    active_sources: int
