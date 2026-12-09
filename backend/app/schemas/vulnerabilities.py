"""Pydantic schemas for Vulnerabilities, Asset-CVE findings, Patch Verification, and Aging."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

VulnStatus = Literal["open", "in_progress", "patched", "mitigated", "accepted_risk"]


class VulnerabilityCreate(BaseModel):
    cve_id: str = Field(min_length=6, max_length=32, pattern=r"^CVE-\d{4}-\d{4,}$")
    title: str = Field(min_length=4, max_length=240)
    description: str = ""
    cvss_v3_score: float = Field(ge=0.0, le=10.0)
    cvss_vector: str = ""
    affected_product: str = Field(min_length=1, max_length=160)
    affected_version_prefix: str = ""
    fixed_version: str = ""
    exploit_available: bool = False
    remediation_guidance: str = ""


class VulnerabilityFeedImportRequest(BaseModel):
    items: list[VulnerabilityCreate] = Field(min_length=1, max_length=500)


class VulnerabilityResponse(BaseModel):
    id: uuid.UUID
    cve_id: str
    title: str
    description: str
    cvss_v3_score: float
    cvss_vector: str
    severity: str
    affected_product: str
    affected_version_prefix: str
    fixed_version: str
    exploit_available: bool
    remediation_guidance: str
    created_at: datetime


class AssetVulnerabilityResponse(BaseModel):
    id: uuid.UUID
    asset_id: uuid.UUID
    vulnerability_id: uuid.UUID
    cve_id: str
    title: str
    severity: str
    cvss_v3_score: float
    status: str
    priority_score: float
    discovered_at: datetime
    remediated_at: datetime | None = None
    verified_by_email: str | None = None
    patch_reference: str | None = None
    notes: str | None = None


class AssetVulnerabilityUpdate(BaseModel):
    status: VulnStatus
    patch_reference: str | None = Field(default=None, max_length=120)
    notes: str | None = None


class VulnerabilityDashboardSummary(BaseModel):
    total_cves: int
    open_findings: int
    patched_findings: int
    critical_open: int
    high_open: int
    aging_over_30_days: int
    by_severity: dict[str, int]
