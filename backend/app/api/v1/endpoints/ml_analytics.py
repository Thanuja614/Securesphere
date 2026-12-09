"""AI/ML Security Anomaly Detection and Model Evaluation API endpoints."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.api.v1.deps import CurrentPrincipal, require_permission
from app.db.session import get_db
from app.schemas.common import PaginatedResponse
from app.schemas.ml_analytics import (
    AnomalyDetectionResponse,
    AnomalyRunSummary,
    MLModelEvaluationResponse,
)
from app.services import ml_service

router = APIRouter(prefix="/ml", tags=["AI & ML Security Analytics"])


@router.post("/detect-anomalies", response_model=AnomalyRunSummary, status_code=status.HTTP_201_CREATED)
def run_anomaly_detection(
    principal: CurrentPrincipal = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
) -> AnomalyRunSummary:
    return ml_service.run_ml_anomaly_detection(db, principal.organization_id, actor=principal.user)


@router.get("/results", response_model=PaginatedResponse[AnomalyDetectionResponse])
def list_anomaly_results(
    anomalies_only: bool = False,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    principal: CurrentPrincipal = Depends(require_permission("alerts:read")),
    db: Session = Depends(get_db),
) -> PaginatedResponse[AnomalyDetectionResponse]:
    items, total, total_pages = ml_service.list_anomaly_results(
        db,
        principal.organization_id,
        anomalies_only=anomalies_only,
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


@router.post("/results/{result_id}/false-positive", response_model=AnomalyDetectionResponse)
def mark_fp(
    result_id: uuid.UUID,
    principal: CurrentPrincipal = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
) -> AnomalyDetectionResponse:
    return ml_service.mark_false_positive(
        db,
        principal.organization_id,
        result_id,
        actor=principal.user,
    )


@router.post(
    "/evaluate-models",
    response_model=MLModelEvaluationResponse,
    status_code=status.HTTP_201_CREATED,
)
def evaluate_models(
    principal: CurrentPrincipal = Depends(require_permission("alerts:write")),
    db: Session = Depends(get_db),
) -> MLModelEvaluationResponse:
    return ml_service.run_and_record_model_evaluation(db, principal.organization_id)


@router.get("/evaluations", response_model=list[MLModelEvaluationResponse])
def list_evaluations(
    principal: CurrentPrincipal = Depends(require_permission("alerts:read")),
    db: Session = Depends(get_db),
) -> list[MLModelEvaluationResponse]:
    return ml_service.list_model_evaluations(db, principal.organization_id)
