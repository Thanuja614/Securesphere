"""Pydantic schemas for Passive Network Security Monitoring."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, Field


class NetworkFlowIngestItem(BaseModel):
    observed_at: datetime | None = None
    source_ip: str = Field(min_length=3, max_length=64)
    destination_ip: str = Field(min_length=3, max_length=64)
    destination_port: int = Field(ge=0, le=65535)
    protocol: str = Field(default="TCP", max_length=16)
    bytes_sent: int = Field(default=0, ge=0)
    bytes_received: int = Field(default=0, ge=0)
    packet_count: int = Field(default=1, ge=1)
    dns_query: str | None = Field(default=None, max_length=255)
    capture_source: str = Field(default="flow_telemetry", max_length=80)


class NetworkFlowBatchRequest(BaseModel):
    flows: list[NetworkFlowIngestItem] = Field(min_length=1, max_length=1000)


class NetworkFlowResponse(BaseModel):
    id: uuid.UUID
    observed_at: datetime
    source_ip: str
    destination_ip: str
    destination_port: int
    protocol: str
    bytes_sent: int
    bytes_received: int
    packet_count: int
    dns_query: str | None = None
    anomaly_score: float
    is_anomalous: bool
    anomaly_reason: str | None = None
    capture_source: str


class NetworkSummaryResponse(BaseModel):
    total_flows: int
    anomalous_flows: int
    total_bytes_sent: int
    total_bytes_received: int
    protocol_distribution: dict[str, int]
    top_talkers: list[dict[str, int | str]]
