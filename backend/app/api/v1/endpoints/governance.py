"""Compliance Intelligence, Automation Playbooks, and Executive Summary APIs."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.api.v1.deps import CurrentPrincipal, require_permission
from app.db.session import get_db
from app.schemas.governance import (
    ComplianceControlResponse,
    ComplianceControlUpdate,
    ComplianceFrameworkSummary,
    ExecutiveSummaryResponse,
    PlaybookCreateRequest,
    PlaybookExecutionResponse,
    PlaybookResponse,
)
from app.services import governance_service

router = APIRouter(prefix="/governance", tags=["Compliance, Playbooks & Executive"])


@router.get("/compliance/summary", response_model=list[ComplianceFrameworkSummary])
def compliance_summary(
    principal: CurrentPrincipal = Depends(require_permission("compliance:read")),
    db: Session = Depends(get_db),
) -> list[ComplianceFrameworkSummary]:
    return governance_service.get_compliance_summary(db, principal.organization_id)


@router.get("/compliance/controls", response_model=list[ComplianceControlResponse])
def list_controls(
    framework: str | None = None,
    principal: CurrentPrincipal = Depends(require_permission("compliance:read")),
    db: Session = Depends(get_db),
) -> list[ComplianceControlResponse]:
    return governance_service.list_compliance_controls(
        db,
        principal.organization_id,
        framework=framework,
    )


@router.patch("/compliance/controls/{control_id}", response_model=ComplianceControlResponse)
def update_control(
    control_id: uuid.UUID,
    payload: ComplianceControlUpdate,
    principal: CurrentPrincipal = Depends(require_permission("compliance:write")),
    db: Session = Depends(get_db),
) -> ComplianceControlResponse:
    return governance_service.update_compliance_control(
        db,
        principal.organization_id,
        control_id,
        payload,
        actor=principal.user,
    )


@router.get("/playbooks", response_model=list[PlaybookResponse])
def list_playbooks(
    principal: CurrentPrincipal = Depends(require_permission("alerts:read")),
    db: Session = Depends(get_db),
) -> list[PlaybookResponse]:
    return governance_service.list_playbooks(db, principal.organization_id)


@router.post("/playbooks", response_model=PlaybookResponse, status_code=status.HTTP_201_CREATED)
def create_playbook(
    payload: PlaybookCreateRequest,
    principal: CurrentPrincipal = Depends(require_permission("playbooks:execute")),
    db: Session = Depends(get_db),
) -> PlaybookResponse:
    return governance_service.create_playbook(
        db,
        principal.organization_id,
        payload,
        actor=principal.user,
    )


@router.post("/playbooks/{playbook_id}/trigger", response_model=PlaybookExecutionResponse)
def trigger_playbook(
    playbook_id: uuid.UUID,
    principal: CurrentPrincipal = Depends(require_permission("playbooks:execute")),
    db: Session = Depends(get_db),
) -> PlaybookExecutionResponse:
    return governance_service.trigger_playbook(
        db,
        principal.organization_id,
        playbook_id,
        actor=principal.user,
    )


@router.post("/playbooks/executions/{execution_id}/approve", response_model=PlaybookExecutionResponse)
def approve_execution(
    execution_id: uuid.UUID,
    principal: CurrentPrincipal = Depends(require_permission("org:manage")),
    db: Session = Depends(get_db),
) -> PlaybookExecutionResponse:
    return governance_service.approve_playbook_execution(
        db,
        principal.organization_id,
        execution_id,
        actor=principal.user,
    )


@router.get("/executive-summary", response_model=ExecutiveSummaryResponse)
def executive_summary(
    principal: CurrentPrincipal = Depends(require_permission("compliance:read")),
    db: Session = Depends(get_db),
) -> ExecutiveSummaryResponse:
    return governance_service.get_executive_summary(db, principal.organization_id)
