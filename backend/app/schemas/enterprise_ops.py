"""Pydantic contracts for Attack Surface Management, Config Drift, and Consent Endpoint Security."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, Field


class ExternalExposureCreate(BaseModel):
    domain: str = Field(min_length=3, max_length=255)
    subdomain: str = Field(min_length=3, max_length=255)
    exposed_service: str = Field(default="https", max_length=64)
    port: int = Field(default=443, ge=1, le=65535)
    tls_cert_expires_at: datetime | None = None
    notes: str = ""


class ExternalExposureResponse(BaseModel):
    id: uuid.UUID
    domain: str
    subdomain: str
    exposed_service: str
    port: int
    tls_cert_expires_at: datetime | None = None
    exposure_risk: str
    change_alert_active: bool
    notes: str
    created_at: datetime


class ConfigBaselineCreate(BaseModel):
    asset_id: uuid.UUID | None = None
    baseline_name: str = Field(min_length=2, max_length=120)
    control_key: str = Field(min_length=2, max_length=120)
    expected_value: str = Field(min_length=1, max_length=255)
    actual_value: str = Field(min_length=1, max_length=255)
    remediation_step: str = ""


class ConfigBaselineResponse(BaseModel):
    id: uuid.UUID
    asset_id: uuid.UUID | None = None
    baseline_name: str
    control_key: str
    expected_value: str
    actual_value: str
    drift_detected: bool
    compliance_status: str
    remediation_step: str
    created_at: datetime


class EndpointAgentRegisterRequest(BaseModel):
    asset_id: uuid.UUID | None = None
    hostname: str = Field(min_length=2, max_length=255)
    agent_version: str = Field(default="1.0.0", max_length=32)
    consent_verified: bool
    telemetry_scope: str = Field(default="inventory,patches,health", max_length=120)
    os_patch_level: str = Field(default="current", max_length=64)


class EndpointAgentResponse(BaseModel):
    id: uuid.UUID
    asset_id: uuid.UUID | None = None
    hostname: str
    agent_version: str
    consent_verified: bool
    telemetry_scope: str
    health_status: str
    os_patch_level: str
    risk_score: float
    last_heartbeat_at: datetime
