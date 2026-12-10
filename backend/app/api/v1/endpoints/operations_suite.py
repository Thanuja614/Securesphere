"""API endpoints for Awareness, Policy Lifecycle, DR Readiness, SLA/Cost, Threat Hunting, and KB."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.api.v1.deps import CurrentPrincipal, require_permission
from app.db.session import get_db
from app.schemas.operations_suite import (
    AwarenessCampaignCreate,
    AwarenessCampaignResponse,
    DisasterRecoveryPlanCreate,
    DisasterRecoveryPlanResponse,
    IncidentCostCreate,
    IncidentCostResponse,
    KnowledgeArticleCreate,
    KnowledgeArticleResponse,
    SecurityPolicyCreate,
    SecurityPolicyResponse,
    ThreatHuntCreate,
    ThreatHuntExecutionResult,
    ThreatHuntResponse,
    TrainingCompletionCreate,
    TrainingCompletionResponse,
)
from app.services import operations_suite_service

router = APIRouter(prefix="/operations", tags=["Security Programs & Threat Hunting"])


@router.get("/awareness/campaigns", response_model=list[AwarenessCampaignResponse])
def list_campaigns(
    principal: CurrentPrincipal = Depends(require_permission("compliance:read")),
    db: Session = Depends(get_db),
) -> list[AwarenessCampaignResponse]:
    return operations_suite_service.list_campaigns(db, principal.organization_id)


@router.post(
    "/awareness/campaigns",
    response_model=AwarenessCampaignResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_campaign(
    payload: AwarenessCampaignCreate,
    principal: CurrentPrincipal = Depends(require_permission("compliance:write")),
    db: Session = Depends(get_db),
) -> AwarenessCampaignResponse:
    return operations_suite_service.create_campaign(
        db, principal.organization_id, payload, actor=principal.user
    )


@router.post(
    "/awareness/campaigns/{campaign_id}/completions",
    response_model=TrainingCompletionResponse,
    status_code=status.HTTP_201_CREATED,
)
def record_completion(
    campaign_id: uuid.UUID,
    payload: TrainingCompletionCreate,
    principal: CurrentPrincipal = Depends(require_permission("compliance:write")),
    db: Session = Depends(get_db),
) -> TrainingCompletionResponse:
    return operations_suite_service.record_training_completion(
        db, principal.organization_id, campaign_id, payload
    )


@router.get("/policies", response_model=list[SecurityPolicyResponse])
def list_policies(
    principal: CurrentPrincipal = Depends(require_permission("compliance:read")),
    db: Session = Depends(get_db),
) -> list[SecurityPolicyResponse]:
    return operations_suite_service.list_policies(db, principal.organization_id)


@router.post("/policies", response_model=SecurityPolicyResponse, status_code=status.HTTP_201_CREATED)
def create_policy(
    payload: SecurityPolicyCreate,
    principal: CurrentPrincipal = Depends(require_permission("compliance:write")),
    db: Session = Depends(get_db),
) -> SecurityPolicyResponse:
    return operations_suite_service.create_policy(
        db, principal.organization_id, payload, actor=principal.user
    )


@router.post("/policies/{policy_id}/approve", response_model=SecurityPolicyResponse)
def approve_policy(
    policy_id: uuid.UUID,
    principal: CurrentPrincipal = Depends(require_permission("compliance:write")),
    db: Session = Depends(get_db),
) -> SecurityPolicyResponse:
    return operations_suite_service.approve_policy(
        db, principal.organization_id, policy_id, actor=principal.user
    )


@router.get("/dr-plans", response_model=list[DisasterRecoveryPlanResponse])
def list_dr_plans(
    principal: CurrentPrincipal = Depends(require_permission("compliance:read")),
    db: Session = Depends(get_db),
) -> list[DisasterRecoveryPlanResponse]:
    return operations_suite_service.list_dr_plans(db, principal.organization_id)


@router.post("/dr-plans", response_model=DisasterRecoveryPlanResponse, status_code=status.HTTP_201_CREATED)
def create_dr_plan(
    payload: DisasterRecoveryPlanCreate,
    principal: CurrentPrincipal = Depends(require_permission("compliance:write")),
    db: Session = Depends(get_db),
) -> DisasterRecoveryPlanResponse:
    return operations_suite_service.create_dr_plan(db, principal.organization_id, payload)


@router.get("/sla-costs", response_model=list[IncidentCostResponse])
def list_incident_costs(
    principal: CurrentPrincipal = Depends(require_permission("incidents:read")),
    db: Session = Depends(get_db),
) -> list[IncidentCostResponse]:
    return operations_suite_service.list_incident_costs(db, principal.organization_id)


@router.post("/sla-costs", response_model=IncidentCostResponse, status_code=status.HTTP_201_CREATED)
def record_incident_cost(
    payload: IncidentCostCreate,
    principal: CurrentPrincipal = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> IncidentCostResponse:
    return operations_suite_service.record_incident_cost(db, principal.organization_id, payload)


@router.get("/threat-hunts", response_model=list[ThreatHuntResponse])
def list_hunts(
    principal: CurrentPrincipal = Depends(require_permission("alerts:read")),
    db: Session = Depends(get_db),
) -> list[ThreatHuntResponse]:
    return operations_suite_service.list_threat_hunts(db, principal.organization_id)


@router.post("/threat-hunts", response_model=ThreatHuntResponse, status_code=status.HTTP_201_CREATED)
def create_hunt(
    payload: ThreatHuntCreate,
    principal: CurrentPrincipal = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
) -> ThreatHuntResponse:
    return operations_suite_service.create_threat_hunt(
        db, principal.organization_id, payload, actor=principal.user
    )


@router.post("/threat-hunts/{hunt_id}/execute", response_model=ThreatHuntExecutionResult)
def run_hunt(
    hunt_id: uuid.UUID,
    principal: CurrentPrincipal = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
) -> ThreatHuntExecutionResult:
    return operations_suite_service.execute_threat_hunt(db, principal.organization_id, hunt_id)


@router.get("/knowledge-base", response_model=list[KnowledgeArticleResponse])
def list_kb(
    principal: CurrentPrincipal = Depends(require_permission("alerts:read")),
    db: Session = Depends(get_db),
) -> list[KnowledgeArticleResponse]:
    return operations_suite_service.list_knowledge_articles(db, principal.organization_id)


@router.post(
    "/knowledge-base",
    response_model=KnowledgeArticleResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_kb(
    payload: KnowledgeArticleCreate,
    principal: CurrentPrincipal = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
) -> KnowledgeArticleResponse:
    return operations_suite_service.create_knowledge_article(
        db, principal.organization_id, payload, actor=principal.user
    )
