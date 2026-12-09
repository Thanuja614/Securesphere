"""Vulnerability Management, CVE Feed Import, Correlation, and Patch Verification APIs."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.api.v1.deps import CurrentPrincipal, require_permission
from app.db.session import get_db
from app.schemas.common import PaginatedResponse
from app.schemas.vulnerabilities import (
    AssetVulnerabilityResponse,
    AssetVulnerabilityUpdate,
    VulnerabilityCreate,
    VulnerabilityDashboardSummary,
    VulnerabilityFeedImportRequest,
    VulnerabilityResponse,
)
from app.services import vulnerability_service

router = APIRouter(prefix="/vulnerabilities", tags=["Vulnerability Management"])


@router.get("/summary", response_model=VulnerabilityDashboardSummary)
def vulnerability_summary(
    principal: CurrentPrincipal = Depends(require_permission("vulnerabilities:read")),
    db: Session = Depends(get_db),
) -> VulnerabilityDashboardSummary:
    return vulnerability_service.get_vulnerability_summary(db, principal.organization_id)


@router.get("", response_model=PaginatedResponse[VulnerabilityResponse])
def list_cves(
    severity: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    principal: CurrentPrincipal = Depends(require_permission("vulnerabilities:read")),
    db: Session = Depends(get_db),
) -> PaginatedResponse[VulnerabilityResponse]:
    items, total, total_pages = vulnerability_service.list_vulnerabilities(
        db,
        principal.organization_id,
        severity=severity,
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


@router.post("", response_model=VulnerabilityResponse, status_code=status.HTTP_201_CREATED)
def create_cve(
    payload: VulnerabilityCreate,
    principal: CurrentPrincipal = Depends(require_permission("vulnerabilities:write")),
    db: Session = Depends(get_db),
) -> VulnerabilityResponse:
    return vulnerability_service.register_vulnerability(db, principal.organization_id, payload)


@router.post("/import-feed")
def import_feed(
    payload: VulnerabilityFeedImportRequest,
    principal: CurrentPrincipal = Depends(require_permission("vulnerabilities:write")),
    db: Session = Depends(get_db),
) -> dict[str, int]:
    return vulnerability_service.import_vulnerability_feed(
        db,
        principal.organization_id,
        payload,
        actor=principal.user,
    )


@router.post("/correlate")
def correlate_assets(
    principal: CurrentPrincipal = Depends(require_permission("vulnerabilities:write")),
    db: Session = Depends(get_db),
) -> dict[str, int]:
    return vulnerability_service.correlate_asset_vulnerabilities(db, principal.organization_id)


@router.get("/findings", response_model=PaginatedResponse[AssetVulnerabilityResponse])
def list_findings(
    status_filter: str | None = Query(default=None, alias="status"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    principal: CurrentPrincipal = Depends(require_permission("vulnerabilities:read")),
    db: Session = Depends(get_db),
) -> PaginatedResponse[AssetVulnerabilityResponse]:
    items, total, total_pages = vulnerability_service.list_asset_findings(
        db,
        principal.organization_id,
        status_filter=status_filter,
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


@router.patch("/findings/{finding_id}", response_model=AssetVulnerabilityResponse)
def update_finding(
    finding_id: uuid.UUID,
    payload: AssetVulnerabilityUpdate,
    principal: CurrentPrincipal = Depends(require_permission("vulnerabilities:write")),
    db: Session = Depends(get_db),
) -> AssetVulnerabilityResponse:
    return vulnerability_service.update_asset_finding(
        db,
        principal.organization_id,
        finding_id,
        payload,
        actor=principal.user,
    )
