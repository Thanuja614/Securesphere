"""Pydantic schemas for Threat Intelligence, STIX 2.1 Import/Export, and Reputation Lookup."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, Field

IndicatorType = Literal["ipv4", "domain", "url", "sha256", "md5"]
ReliabilityGrade = Literal["A", "B", "C", "D", "E", "F"]
TLPLevel = Literal["WHITE", "GREEN", "AMBER", "RED"]


class ThreatIndicatorCreate(BaseModel):
    indicator_type: IndicatorType
    value: str = Field(min_length=3, max_length=512)
    threat_type: str = Field(default="malware", max_length=48)
    confidence_score: int = Field(default=80, ge=0, le=100)
    reliability: ReliabilityGrade = "B"
    source_name: str = Field(default="internal_soc", max_length=120)
    tlp: TLPLevel = "AMBER"
    description: str = ""
    tags: list[str] = Field(default_factory=list)
    expires_at: datetime | None = None


class ThreatIndicatorResponse(BaseModel):
    id: uuid.UUID
    indicator_type: str
    value: str
    threat_type: str
    confidence_score: int
    reliability: str
    source_name: str
    tlp: str
    stix_id: str | None = None
    description: str
    tags: list[str]
    valid_from: datetime
    expires_at: datetime | None = None
    is_active: bool
    age_days: int
    created_at: datetime


class StixImportRequest(BaseModel):
    source_name: str = Field(default="stix_feed", max_length=120)
    reliability: ReliabilityGrade = "B"
    tlp: TLPLevel = "GREEN"
    bundle: dict[str, Any]


class IndicatorRelationshipCreate(BaseModel):
    target_indicator_id: uuid.UUID
    relationship_type: Literal[
        "communicates_with", "attributed_to", "drops", "resolves_to"
    ] = "communicates_with"


class ReputationLookupResponse(BaseModel):
    query: str
    matched: bool
    highest_confidence: int
    indicators: list[ThreatIndicatorResponse]
