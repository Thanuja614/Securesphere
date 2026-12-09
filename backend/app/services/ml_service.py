"""ML Anomaly Detection, False-Positive Tracking, and Model Evaluation service."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.engines.ml_anomaly_engine import (
    detect_authentication_anomalies,
    detect_network_anomalies_ml,
    evaluate_xgboost_threat_classifier,
)
from app.models.iam import User
from app.models.logs import SecurityEvent
from app.models.ml_analytics import AnomalyDetectionResult, MLModelEvaluation
from app.models.network import NetworkFlowEvent
from app.repositories.base import TenantRepository
from app.schemas.ml_analytics import (
    AnomalyDetectionResponse,
    AnomalyRunSummary,
    MLModelEvaluationResponse,
)
from app.services.audit_service import record_audit_event

_anom_repo = TenantRepository(AnomalyDetectionResult, "AnomalyDetectionResult")


def run_ml_anomaly_detection(
    db: Session,
    organization_id: uuid.UUID,
    *,
    actor: User,
) -> AnomalyRunSummary:
    auth_rows = list(
        db.scalars(
            select(SecurityEvent)
            .where(
                SecurityEvent.organization_id == organization_id,
                SecurityEvent.category == "authentication",
            )
            .order_by(SecurityEvent.event_timestamp.desc())
            .limit(1000)
        ).all()
    )
    flow_rows = list(
        db.scalars(
            select(NetworkFlowEvent)
            .where(NetworkFlowEvent.organization_id == organization_id)
            .order_by(NetworkFlowEvent.observed_at.desc())
            .limit(1000)
        ).all()
    )

    auth_dicts = [
        {
            "actor_username": e.actor_username,
            "source_ip": e.source_ip,
            "outcome": e.outcome,
            "event_timestamp": e.event_timestamp,
        }
        for e in auth_rows
    ]
    flow_dicts = [
        {
            "source_ip": f.source_ip,
            "destination_ip": f.destination_ip,
            "destination_port": f.destination_port,
            "bytes_sent": f.bytes_sent,
        }
        for f in flow_rows
    ]

    auth_results = detect_authentication_anomalies(auth_dicts)
    net_results = detect_network_anomalies_ml(flow_dicts)
    now = datetime.now(UTC)

    persisted: list[AnomalyDetectionResult] = []
    for item in [*auth_results, *net_results]:
        row = AnomalyDetectionResult(
            organization_id=organization_id,
            model_name=f"isolation_forest_{item.domain}_v1",
            domain=item.domain,
            entity_key=item.entity_key,
            anomaly_score=item.anomaly_score,
            is_anomaly=item.is_anomaly,
            risk_level=item.risk_level,
            feature_contributions=item.feature_contributions,
            explanation_summary=item.explanation_summary,
            evaluated_at=now,
        )
        db.add(row)
        persisted.append(row)

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        action="ml.anomaly_detection.executed",
        resource_type="anomaly_detection",
        details={
            "auth_entities": len(auth_results),
            "network_entities": len(net_results),
            "anomalies": sum(1 for r in persisted if r.is_anomaly),
        },
    )
    db.commit()
    for row in persisted:
        db.refresh(row)

    return AnomalyRunSummary(
        auth_entities_scored=len(auth_results),
        network_entities_scored=len(net_results),
        anomalies_detected=sum(1 for r in persisted if r.is_anomaly),
        results=[AnomalyDetectionResponse.model_validate(r, from_attributes=True) for r in persisted],
    )


def list_anomaly_results(
    db: Session,
    organization_id: uuid.UUID,
    *,
    anomalies_only: bool = False,
    page: int = 1,
    page_size: int = 50,
) -> tuple[list[AnomalyDetectionResponse], int, int]:
    filters = [AnomalyDetectionResult.is_anomaly.is_(True)] if anomalies_only else []
    rows, total, total_pages = _anom_repo.list_paginated(
        db,
        organization_id,
        page=page,
        page_size=page_size,
        extra_filters=filters,
        order_by=AnomalyDetectionResult.anomaly_score.desc(),
    )
    return (
        [AnomalyDetectionResponse.model_validate(r, from_attributes=True) for r in rows],
        total,
        total_pages,
    )


def mark_false_positive(
    db: Session,
    organization_id: uuid.UUID,
    result_id: uuid.UUID,
    *,
    actor: User,
) -> AnomalyDetectionResponse:
    row = _anom_repo.get_or_404(db, organization_id, result_id)
    row.false_positive_marked = True
    record_audit_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        action="ml.anomaly.false_positive_marked",
        resource_type="anomaly_detection",
        resource_id=str(row.id),
    )
    db.commit()
    db.refresh(row)
    return AnomalyDetectionResponse.model_validate(row, from_attributes=True)


def run_and_record_model_evaluation(
    db: Session,
    organization_id: uuid.UUID,
) -> MLModelEvaluationResponse:
    metrics = evaluate_xgboost_threat_classifier()
    row = MLModelEvaluation(
        organization_id=organization_id,
        model_name=metrics.model_name,
        algorithm=metrics.algorithm,
        sample_count=metrics.sample_count,
        precision_score=metrics.precision_score,
        recall_score=metrics.recall_score,
        f1_score=metrics.f1_score,
        roc_auc=metrics.roc_auc,
        false_positive_rate=metrics.false_positive_rate,
        evaluated_at=datetime.now(UTC),
        metadata_json={"feature_importances": metrics.feature_importances},
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return MLModelEvaluationResponse.model_validate(row, from_attributes=True)


def list_model_evaluations(
    db: Session,
    organization_id: uuid.UUID,
) -> list[MLModelEvaluationResponse]:
    rows = db.scalars(
        select(MLModelEvaluation)
        .where(MLModelEvaluation.organization_id == organization_id)
        .order_by(MLModelEvaluation.evaluated_at.desc())
    ).all()
    return [MLModelEvaluationResponse.model_validate(r, from_attributes=True) for r in rows]
