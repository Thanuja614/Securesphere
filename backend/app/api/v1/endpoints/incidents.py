"""Incident Response Management API endpoints."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session

from app.api.v1.deps import CurrentPrincipal, require_permission
from app.db.session import get_db
from app.schemas.common import PaginatedResponse
from app.schemas.incidents import (
    IncidentCreateRequest,
    IncidentDetailResponse,
    IncidentEvidenceCreate,
    IncidentEvidenceResponse,
    IncidentMetricsResponse,
    IncidentResponse,
    IncidentTaskCreate,
    IncidentTaskResponse,
    IncidentTaskUpdate,
    IncidentTimelineCreate,
    IncidentTimelineResponse,
    IncidentUpdateRequest,
)
from app.services import incident_service

router = APIRouter(prefix="/incidents", tags=["Incident Response Management"])


class EscalateRequest(BaseModel):
    reason: str = Field(min_length=3, max_length=255)


@router.get("/metrics", response_model=IncidentMetricsResponse)
def incident_metrics(
    principal: CurrentPrincipal = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
) -> IncidentMetricsResponse:
    return incident_service.get_incident_metrics(db, principal.organization_id)


@router.get("", response_model=PaginatedResponse[IncidentResponse])
def list_incidents(
    status_filter: str | None = Query(default=None, alias="status"),
    severity: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    principal: CurrentPrincipal = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
) -> PaginatedResponse[IncidentResponse]:
    items, total, total_pages = incident_service.list_incidents(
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


@router.post("", response_model=IncidentDetailResponse, status_code=status.HTTP_201_CREATED)
def create_incident(
    payload: IncidentCreateRequest,
    principal: CurrentPrincipal = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> IncidentDetailResponse:
    return incident_service.create_incident(
        db,
        principal.organization_id,
        payload,
        actor=principal.user,
    )


@router.get("/{incident_id}", response_model=IncidentDetailResponse)
def get_incident(
    incident_id: uuid.UUID,
    principal: CurrentPrincipal = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
) -> IncidentDetailResponse:
    return incident_service.get_incident_detail(db, principal.organization_id, incident_id)


@router.patch("/{incident_id}", response_model=IncidentDetailResponse)
def update_incident(
    incident_id: uuid.UUID,
    payload: IncidentUpdateRequest,
    principal: CurrentPrincipal = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> IncidentDetailResponse:
    return incident_service.update_incident(
        db,
        principal.organization_id,
        incident_id,
        payload,
        actor=principal.user,
    )


@router.post("/{incident_id}/escalate", response_model=IncidentDetailResponse)
def escalate_incident(
    incident_id: uuid.UUID,
    payload: EscalateRequest,
    principal: CurrentPrincipal = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> IncidentDetailResponse:
    return incident_service.escalate_incident(
        db,
        principal.organization_id,
        incident_id,
        reason=payload.reason,
        actor=principal.user,
    )


@router.post(
    "/{incident_id}/tasks",
    response_model=IncidentTaskResponse,
    status_code=status.HTTP_201_CREATED,
)
def add_task(
    incident_id: uuid.UUID,
    payload: IncidentTaskCreate,
    principal: CurrentPrincipal = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> IncidentTaskResponse:
    return incident_service.add_task(db, principal.organization_id, incident_id, payload)


@router.patch("/{incident_id}/tasks/{task_id}", response_model=IncidentTaskResponse)
def update_task(
    incident_id: uuid.UUID,
    task_id: uuid.UUID,
    payload: IncidentTaskUpdate,
    principal: CurrentPrincipal = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> IncidentTaskResponse:
    return incident_service.update_task(
        db,
        principal.organization_id,
        incident_id,
        task_id,
        payload,
    )


@router.post(
    "/{incident_id}/timeline",
    response_model=IncidentTimelineResponse,
    status_code=status.HTTP_201_CREATED,
)
def add_timeline(
    incident_id: uuid.UUID,
    payload: IncidentTimelineCreate,
    principal: CurrentPrincipal = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> IncidentTimelineResponse:
    return incident_service.add_timeline_note(
        db,
        principal.organization_id,
        incident_id,
        payload,
        actor=principal.user,
    )


@router.post(
    "/{incident_id}/evidence",
    response_model=IncidentEvidenceResponse,
    status_code=status.HTTP_201_CREATED,
)
def add_evidence(
    incident_id: uuid.UUID,
    payload: IncidentEvidenceCreate,
    principal: CurrentPrincipal = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> IncidentEvidenceResponse:
    return incident_service.add_evidence(
        db,
        principal.organization_id,
        incident_id,
        payload,
        actor=principal.user,
    )
