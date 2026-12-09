"""Threat Correlation, Investigations, Recommendations, and Predictive Risk APIs."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.api.v1.deps import CurrentPrincipal, require_permission
from app.db.session import get_db
from app.schemas.intelligence import (
    InvestigationNoteUpdate,
    RecommendationDecisionRequest,
    RiskForecastResponse,
    SecurityRecommendationResponse,
    ThreatInvestigationResponse,
)
from app.services import intelligence_service

router = APIRouter(prefix="/intelligence", tags=["Threat Correlation & Risk Intelligence"])


@router.post("/correlate", response_model=list[ThreatInvestigationResponse])
def correlate(
    principal: CurrentPrincipal = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
) -> list[ThreatInvestigationResponse]:
    return intelligence_service.run_correlation(db, principal.organization_id)


@router.get("/investigations", response_model=list[ThreatInvestigationResponse])
def list_investigations(
    principal: CurrentPrincipal = Depends(require_permission("alerts:read")),
    db: Session = Depends(get_db),
) -> list[ThreatInvestigationResponse]:
    return intelligence_service.list_investigations(db, principal.organization_id)


@router.patch("/investigations/{investigation_id}", response_model=ThreatInvestigationResponse)
def update_investigation(
    investigation_id: uuid.UUID,
    payload: InvestigationNoteUpdate,
    principal: CurrentPrincipal = Depends(require_permission("incidents:write")),
    db: Session = Depends(get_db),
) -> ThreatInvestigationResponse:
    return intelligence_service.update_investigation(
        db,
        principal.organization_id,
        investigation_id,
        payload,
    )


@router.post("/recommendations/generate", response_model=list[SecurityRecommendationResponse])
def generate_recommendations(
    principal: CurrentPrincipal = Depends(require_permission("alerts:read")),
    db: Session = Depends(get_db),
) -> list[SecurityRecommendationResponse]:
    return intelligence_service.generate_recommendations(db, principal.organization_id)


@router.post("/recommendations/{recommendation_id}/decide", response_model=SecurityRecommendationResponse)
def decide_recommendation(
    recommendation_id: uuid.UUID,
    payload: RecommendationDecisionRequest,
    principal: CurrentPrincipal = Depends(require_permission("org:manage")),
    db: Session = Depends(get_db),
) -> SecurityRecommendationResponse:
    return intelligence_service.decide_recommendation(
        db,
        principal.organization_id,
        recommendation_id,
        payload,
        actor=principal.user,
    )


@router.get("/risk-forecast", response_model=RiskForecastResponse)
def risk_forecast(
    principal: CurrentPrincipal = Depends(require_permission("alerts:read")),
    db: Session = Depends(get_db),
) -> RiskForecastResponse:
    return intelligence_service.get_risk_forecast(db, principal.organization_id)
