"""API endpoints for Attack Surface Management, Config Drift, and Consent Endpoint Security."""

from __future__ import annotations

from fastapi import APIRouter, Depends, status
from sqlalchemy.orm import Session

from app.api.v1.deps import CurrentPrincipal, require_permission
from app.db.session import get_db
from app.schemas.enterprise_ops import (
    ConfigBaselineCreate,
    ConfigBaselineResponse,
    EndpointAgentRegisterRequest,
    EndpointAgentResponse,
    ExternalExposureCreate,
    ExternalExposureResponse,
)
from app.services import enterprise_ops_service

router = APIRouter(prefix="/enterprise", tags=["Attack Surface, Config & Endpoints"])


@router.get("/asm/exposures", response_model=list[ExternalExposureResponse])
def list_exposures(
    principal: CurrentPrincipal = Depends(require_permission("assets:read")),
    db: Session = Depends(get_db),
) -> list[ExternalExposureResponse]:
    return enterprise_ops_service.list_external_exposures(db, principal.organization_id)


@router.post("/asm/exposures", response_model=ExternalExposureResponse, status_code=status.HTTP_201_CREATED)
def register_exposure(
    payload: ExternalExposureCreate,
    principal: CurrentPrincipal = Depends(require_permission("assets:write")),
    db: Session = Depends(get_db),
) -> ExternalExposureResponse:
    return enterprise_ops_service.register_external_exposure(
        db,
        principal.organization_id,
        payload,
        actor=principal.user,
    )


@router.get("/config/baselines", response_model=list[ConfigBaselineResponse])
def list_baselines(
    drift_only: bool = False,
    principal: CurrentPrincipal = Depends(require_permission("assets:read")),
    db: Session = Depends(get_db),
) -> list[ConfigBaselineResponse]:
    return enterprise_ops_service.list_config_baselines(
        db,
        principal.organization_id,
        drift_only=drift_only,
    )


@router.post("/config/baselines", response_model=ConfigBaselineResponse, status_code=status.HTTP_201_CREATED)
def create_baseline_check(
    payload: ConfigBaselineCreate,
    principal: CurrentPrincipal = Depends(require_permission("assets:write")),
    db: Session = Depends(get_db),
) -> ConfigBaselineResponse:
    return enterprise_ops_service.record_config_baseline_check(db, principal.organization_id, payload)


@router.get("/endpoints", response_model=list[EndpointAgentResponse])
def list_endpoints(
    principal: CurrentPrincipal = Depends(require_permission("assets:read")),
    db: Session = Depends(get_db),
) -> list[EndpointAgentResponse]:
    return enterprise_ops_service.list_endpoint_agents(db, principal.organization_id)


@router.post("/endpoints", response_model=EndpointAgentResponse, status_code=status.HTTP_201_CREATED)
def register_endpoint(
    payload: EndpointAgentRegisterRequest,
    principal: CurrentPrincipal = Depends(require_permission("assets:write")),
    db: Session = Depends(get_db),
) -> EndpointAgentResponse:
    return enterprise_ops_service.register_endpoint_agent(
        db,
        principal.organization_id,
        payload,
        actor=principal.user,
    )
