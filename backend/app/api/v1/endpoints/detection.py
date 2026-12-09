"""Threat Detection Rules, Sigma Evaluation, and Alert Triage API endpoints."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.api.v1.deps import CurrentPrincipal, require_permission
from app.db.session import get_db
from app.schemas.common import PaginatedResponse
from app.schemas.detection import (
    AlertTriageRequest,
    BulkAlertTriageRequest,
    DetectionRuleCreate,
    DetectionRuleResponse,
    DetectionRunResponse,
    SecurityAlertResponse,
)
from app.services import detection_service

router = APIRouter(prefix="/detection", tags=["Threat Detection & Alerts"])


@router.get("/rules", response_model=list[DetectionRuleResponse])
def list_rules(
    principal: CurrentPrincipal = Depends(require_permission("alerts:read")),
    db: Session = Depends(get_db),
) -> list[DetectionRuleResponse]:
    return detection_service.list_detection_rules(db, principal.organization_id)


@router.post("/rules", response_model=DetectionRuleResponse, status_code=status.HTTP_201_CREATED)
def create_rule(
    payload: DetectionRuleCreate,
    principal: CurrentPrincipal = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
) -> DetectionRuleResponse:
    return detection_service.create_detection_rule(
        db,
        principal.organization_id,
        payload,
        actor=principal.user,
    )


@router.post("/evaluate", response_model=DetectionRunResponse)
def evaluate_rules(
    principal: CurrentPrincipal = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
) -> DetectionRunResponse:
    return detection_service.evaluate_detection_rules(db, principal.organization_id)


@router.get("/alerts", response_model=PaginatedResponse[SecurityAlertResponse])
def list_alerts(
    status_filter: str | None = Query(default=None, alias="status"),
    severity: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    principal: CurrentPrincipal = Depends(require_permission("alerts:read")),
    db: Session = Depends(get_db),
) -> PaginatedResponse[SecurityAlertResponse]:
    items, total, total_pages = detection_service.list_alerts(
        db,
        principal.organization_id,
        status_filter=status_filter,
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


@router.patch("/alerts/{alert_id}", response_model=SecurityAlertResponse)
def triage_alert(
    alert_id: uuid.UUID,
    payload: AlertTriageRequest,
    principal: CurrentPrincipal = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
) -> SecurityAlertResponse:
    return detection_service.triage_alert(
        db,
        principal.organization_id,
        alert_id,
        payload,
        actor=principal.user,
    )


@router.post("/alerts/bulk-triage")
def bulk_triage(
    payload: BulkAlertTriageRequest,
    principal: CurrentPrincipal = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
) -> dict[str, int]:
    count = detection_service.bulk_triage_alerts(
        db,
        principal.organization_id,
        payload,
        actor=principal.user,
    )
    return {"updated_count": count}
