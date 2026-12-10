"""Pydantic contracts for CSPM, Container, DLP/Secrets, Digital Forensics, TPRM, and API Security."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field


class CloudPostureCreate(BaseModel):
    provider: Literal["aws", "azure", "gcp", "kubernetes", "docker"]
    resource_type: str = Field(min_length=2, max_length=64)
    resource_identifier: str = Field(min_length=2, max_length=255)
    region: str = "us-east-1"
    is_public: bool = False
    encryption_enabled: bool = True
    privileged_container: bool = False


class CloudPostureResponse(BaseModel):
    id: uuid.UUID
    provider: str
    resource_type: str
    resource_identifier: str
    region: str
    is_public: bool
    encryption_enabled: bool
    privileged_container: bool
    posture_status: str
    findings: list[str]
    created_at: datetime


class DlpScanRequest(BaseModel):
    source_location: str = Field(min_length=2, max_length=255)
    channel: Literal["repository", "email", "storage", "endpoint"] = "repository"
    content_sample: str = Field(min_length=1, max_length=200_000)


class DlpEventResponse(BaseModel):
    id: uuid.UUID
    source_location: str
    channel: str
    finding_type: str
    severity: str
    redacted_excerpt: str
    status: str
    created_at: datetime


class ForensicCaseCreate(BaseModel):
    title: str = Field(min_length=4, max_length=220)
    summary: str = ""


class CustodyEventCreate(BaseModel):
    artifact_label: str = Field(min_length=2, max_length=160)
    artifact_sha256: str = Field(min_length=64, max_length=64)
    action: Literal["acquired", "transferred", "analyzed", "sealed"]
    notes: str = ""


class CustodyEventResponse(BaseModel):
    id: uuid.UUID
    artifact_label: str
    artifact_sha256: str
    action: str
    custodian_email: str
    notes: str
    occurred_at: datetime


class ForensicCaseResponse(BaseModel):
    id: uuid.UUID
    case_number: str
    title: str
    lead_examiner_email: str
    status: str
    summary: str
    custody_events: list[CustodyEventResponse]
    created_at: datetime


class VendorRiskCreate(BaseModel):
    vendor_name: str = Field(min_length=2, max_length=160)
    service_category: str = Field(min_length=2, max_length=80)
    data_access_tier: Literal["public", "internal", "confidential", "restricted"] = "internal"
    soc2_verified: bool = False
    notes: str = ""


class VendorRiskResponse(BaseModel):
    id: uuid.UUID
    vendor_name: str
    service_category: str
    data_access_tier: str
    inherent_risk_score: float
    assessment_status: str
    soc2_verified: bool
    notes: str
    created_at: datetime


class ApiInventoryCreate(BaseModel):
    service_name: str = Field(min_length=2, max_length=120)
    base_url: str = Field(min_length=5, max_length=255)
    auth_scheme: str = Field(default="oauth2_jwt", max_length=48)
    tls_enforced: bool = True
    rate_limit_rpm: int = Field(default=120, ge=0, le=100_000)


class ApiInventoryResponse(BaseModel):
    id: uuid.UUID
    service_name: str
    base_url: str
    auth_scheme: str
    tls_enforced: bool
    rate_limit_rpm: int
    risk_findings: list[str]
    created_at: datetime
