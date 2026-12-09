"""Threat Intelligence Management and STIX 2.1 API endpoints."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.api.v1.deps import CurrentPrincipal, require_permission
from app.db.session import get_db
from app.schemas.common import PaginatedResponse
from app.schemas.threat_intel import (
    IndicatorRelationshipCreate,
    ReputationLookupResponse,
    StixImportRequest,
    ThreatIndicatorCreate,
    ThreatIndicatorResponse,
)
from app.services import threat_intel_service

router = APIRouter(prefix="/intel", tags=["Threat Intelligence"])


@router.get("/indicators", response_model=PaginatedResponse[ThreatIndicatorResponse])
def list_indicators(
    query: str | None = None,
    indicator_type: str | None = None,
    active_only: bool = True,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    principal: CurrentPrincipal = Depends(require_permission("intel:read")),
    db: Session = Depends(get_db),
) -> PaginatedResponse[ThreatIndicatorResponse]:
    items, total, total_pages = threat_intel_service.list_indicators(
        db,
        principal.organization_id,
        query=query,
        indicator_type=indicator_type,
        active_only=active_only,
        page=page,
        page_size=page_size,
    )
    return PaginatedResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.post("/indicators", response_model=ThreatIndicatorResponse, status_code=status.HTTP_201_CREATED)
def create_indicator(
    payload: ThreatIndicatorCreate,
    principal: CurrentPrincipal = Depends(require_permission("intel:write")),
    db: Session = Depends(get_db),
) -> ThreatIndicatorResponse:
    return threat_intel_service.create_indicator(
        db,
        principal.organization_id,
        payload,
        actor=principal.user,
    )


@router.post("/stix/import")
def import_stix(
    payload: StixImportRequest,
    principal: CurrentPrincipal = Depends(require_permission("intel:write")),
    db: Session = Depends(get_db),
) -> dict[str, int]:
    return threat_intel_service.import_stix_bundle(
        db,
        principal.organization_id,
        payload,
        actor=principal.user,
    )


@router.get("/stix/export")
def export_stix(
    principal: CurrentPrincipal = Depends(require_permission("intel:read")),
    db: Session = Depends(get_db),
) -> dict:
    return threat_intel_service.export_org_stix(db, principal.organization_id)


@router.get("/lookup", response_model=ReputationLookupResponse)
def lookup_reputation(
    value: str = Query(min_length=3),
    principal: CurrentPrincipal = Depends(require_permission("intel:read")),
    db: Session = Depends(get_db),
) -> ReputationLookupResponse:
    return threat_intel_service.lookup_reputation(db, principal.organization_id, value)


@router.post("/expire")
def expire_indicators(
    principal: CurrentPrincipal = Depends(require_permission("intel:write")),
    db: Session = Depends(get_db),
) -> dict[str, int]:
    return {"expired_count": threat_intel_service.expire_stale_indicators(db, principal.organization_id)}


@router.post("/indicators/{indicator_id}/relationships", status_code=status.HTTP_201_CREATED)
def link_indicator(
    indicator_id: uuid.UUID,
    payload: IndicatorRelationshipCreate,
    principal: CurrentPrincipal = Depends(require_permission("intel:write")),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    return threat_intel_service.link_indicators(db, principal.organization_id, indicator_id, payload)
