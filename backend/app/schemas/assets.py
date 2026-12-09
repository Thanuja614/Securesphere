"""Pydantic contracts for Asset Discovery, Scope Governance, Software, and Relationships."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Literal

from pydantic import BaseModel, Field

DeviceClass = Literal[
    "server",
    "endpoint",
    "database",
    "firewall",
    "cloud_workload",
    "domain_controller",
    "network_appliance",
]
ExposureLevel = Literal["internal", "dmz", "partner", "internet"]
LifecycleState = Literal["provisioning", "active", "maintenance", "quarantined", "decommissioned"]


class AuthorizationScopeCreate(BaseModel):
    name: str = Field(min_length=2, max_length=120)
    cidr_ranges: list[str] = Field(default_factory=list)
    allowed_domains: list[str] = Field(default_factory=list)
    max_rate_per_sec: int = Field(default=15, ge=1, le=25)
    notes: str | None = None


class AuthorizationScopeResponse(BaseModel):
    id: uuid.UUID
    name: str
    cidr_ranges: list[str]
    allowed_domains: list[str]
    max_rate_per_sec: int
    approved_by_email: str
    is_active: bool
    notes: str | None = None
    created_at: datetime


class AssetCreateRequest(BaseModel):
    hostname: str = Field(min_length=2, max_length=255)
    ip_address: str = Field(min_length=3, max_length=64)
    mac_address: str | None = Field(default=None, max_length=32)
    device_class: DeviceClass = "server"
    environment: Literal["production", "staging", "development", "lab"] = "production"
    os_name: str = Field(default="Linux", max_length=120)
    os_version: str = Field(default="", max_length=64)
    owner_email: str = Field(default="", max_length=255)
    business_unit: str = Field(default="Core Infrastructure", max_length=120)
    criticality_score: int = Field(default=50, ge=0, le=100)
    exposure: ExposureLevel = "internal"
    tags: list[str] = Field(default_factory=list)


class AssetUpdateRequest(BaseModel):
    ip_address: str | None = None
    device_class: DeviceClass | None = None
    os_name: str | None = None
    os_version: str | None = None
    owner_email: str | None = None
    criticality_score: int | None = Field(default=None, ge=0, le=100)
    lifecycle_state: LifecycleState | None = None
    exposure: ExposureLevel | None = None
    tags: list[str] | None = None


class SoftwareItemCreate(BaseModel):
    vendor: str = Field(min_length=1, max_length=120)
    product: str = Field(min_length=1, max_length=160)
    version: str = Field(min_length=1, max_length=80)
    cpe_uri: str | None = Field(default=None, max_length=255)
    install_path: str | None = Field(default=None, max_length=255)


class SoftwareItemResponse(BaseModel):
    id: uuid.UUID
    asset_id: uuid.UUID
    vendor: str
    product: str
    version: str
    cpe_uri: str | None = None
    install_path: str | None = None
    created_at: datetime


class AssetRelationshipCreate(BaseModel):
    target_asset_id: uuid.UUID
    relationship_type: Literal["depends_on", "connects_to", "hosts", "replicates_to"] = "depends_on"
    protocol_port: str | None = Field(default=None, max_length=32)


class AssetRelationshipResponse(BaseModel):
    id: uuid.UUID
    source_asset_id: uuid.UUID
    target_asset_id: uuid.UUID
    relationship_type: str
    protocol_port: str | None = None
    created_at: datetime


class AssetResponse(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    hostname: str
    ip_address: str
    mac_address: str | None = None
    device_class: str
    environment: str
    os_name: str
    os_version: str
    owner_email: str
    business_unit: str
    criticality_score: int
    risk_score: float
    lifecycle_state: str
    exposure: str
    tags: list[str]
    last_seen_at: datetime | None = None
    created_at: datetime


class AssetDiscoveryBatchRequest(BaseModel):
    candidates: list[AssetCreateRequest] = Field(min_length=1, max_length=50)
    enforce_scope: bool = True


class AssetDiscoveryBatchResult(BaseModel):
    enrolled: list[AssetResponse]
    rejected: list[dict[str, str]]
