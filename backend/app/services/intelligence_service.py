"""Threat Correlation, Recommendation Approval Workflow, and Predictive Risk service."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.exceptions import ValidationError
from app.engines.correlation_engine import correlate_security_signals
from app.engines.recommendation_engine import (
    forecast_risk_trajectory,
    generate_defensive_recommendations,
)
from app.models.iam import User
from app.models.intelligence import SecurityRecommendation, ThreatInvestigation
from app.models.logs import SecurityEvent
from app.models.ml_analytics import AnomalyDetectionResult
from app.models.network import NetworkFlowEvent
from app.models.vulnerabilities import AssetVulnerability
from app.repositories.base import TenantRepository
from app.schemas.intelligence import (
    InvestigationNoteUpdate,
    RecommendationDecisionRequest,
    RiskForecastResponse,
    SecurityRecommendationResponse,
    ThreatInvestigationResponse,
)
from app.services.audit_service import record_audit_event
from app.services.dashboard_service import get_soc_dashboard_overview

_inv_repo = TenantRepository(ThreatInvestigation, "ThreatInvestigation")
_rec_repo = TenantRepository(SecurityRecommendation, "SecurityRecommendation")


def run_correlation(db: Session, organization_id: uuid.UUID) -> list[ThreatInvestigationResponse]:
    events = [
        {
            "id": e.id,
            "actor_username": e.actor_username,
            "source_ip": e.source_ip,
            "category": e.category,
            "outcome": e.outcome,
            "severity": e.severity,
            "message": e.message,
            "event_timestamp": e.event_timestamp,
        }
        for e in db.scalars(
            select(SecurityEvent)
            .where(SecurityEvent.organization_id == organization_id)
            .order_by(SecurityEvent.event_timestamp.desc())
            .limit(500)
        ).all()
    ]
    anomalies = [
        {
            "id": a.id,
            "entity_key": a.entity_key,
            "is_anomaly": a.is_anomaly,
            "risk_level": a.risk_level,
            "explanation_summary": a.explanation_summary,
            "evaluated_at": a.evaluated_at,
        }
        for a in db.scalars(
            select(AnomalyDetectionResult).where(
                AnomalyDetectionResult.organization_id == organization_id,
                AnomalyDetectionResult.is_anomaly.is_(True),
            )
        ).all()
    ]
    flows = [
        {
            "id": f.id,
            "source_ip": f.source_ip,
            "destination_ip": f.destination_ip,
            "destination_port": f.destination_port,
            "protocol": f.protocol,
            "is_anomalous": f.is_anomalous,
            "anomaly_reason": f.anomaly_reason,
            "observed_at": f.observed_at,
        }
        for f in db.scalars(
            select(NetworkFlowEvent).where(
                NetworkFlowEvent.organization_id == organization_id,
                NetworkFlowEvent.is_anomalous.is_(True),
            )
        ).all()
    ]

    cases = correlate_security_signals(events=events, anomalies=anomalies, flows=flows)
    results: list[ThreatInvestigation] = []
    for case in cases:
        existing = db.scalar(
            select(ThreatInvestigation).where(
                ThreatInvestigation.organization_id == organization_id,
                ThreatInvestigation.investigation_key == case.investigation_key,
                ThreatInvestigation.status != "closed",
            )
        )
        if existing is None:
            row = ThreatInvestigation(
                organization_id=organization_id,
                investigation_key=case.investigation_key,
                title=case.title,
                severity=case.severity,
                confidence_score=case.confidence_score,
                kill_chain_stages=case.kill_chain_stages,
                correlated_event_count=len(case.timeline),
                timeline=case.timeline,
                first_seen_at=case.first_seen_at,
                last_seen_at=case.last_seen_at,
            )
            db.add(row)
            results.append(row)
        else:
            existing.confidence_score = case.confidence_score
            existing.kill_chain_stages = case.kill_chain_stages
            existing.correlated_event_count = len(case.timeline)
            existing.timeline = case.timeline
            existing.last_seen_at = case.last_seen_at
            results.append(existing)

    db.commit()
    for row in results:
        db.refresh(row)
    return [ThreatInvestigationResponse.model_validate(r, from_attributes=True) for r in results]


def list_investigations(
    db: Session,
    organization_id: uuid.UUID,
) -> list[ThreatInvestigationResponse]:
    rows = db.scalars(
        select(ThreatInvestigation)
        .where(ThreatInvestigation.organization_id == organization_id)
        .order_by(ThreatInvestigation.confidence_score.desc())
    ).all()
    return [ThreatInvestigationResponse.model_validate(r, from_attributes=True) for r in rows]


def update_investigation(
    db: Session,
    organization_id: uuid.UUID,
    investigation_id: uuid.UUID,
    payload: InvestigationNoteUpdate,
) -> ThreatInvestigationResponse:
    row = _inv_repo.get_or_404(db, organization_id, investigation_id)
    if payload.status is not None:
        row.status = payload.status
    if payload.analyst_notes is not None:
        row.analyst_notes = payload.analyst_notes
    db.commit()
    db.refresh(row)
    return ThreatInvestigationResponse.model_validate(row, from_attributes=True)


def generate_recommendations(
    db: Session,
    organization_id: uuid.UUID,
) -> list[SecurityRecommendationResponse]:
    open_vulns = db.scalars(
        select(AssetVulnerability).where(
            AssetVulnerability.organization_id == organization_id,
            AssetVulnerability.status.in_(["open", "in_progress"]),
        )
    ).all()
    crit_vulns = sum(1 for v in open_vulns if v.vulnerability.severity == "critical")
    priv_no_mfa = len(
        db.scalars(
            select(User).where(
                User.organization_id == organization_id,
                User.is_privileged.is_(True),
                User.mfa_enabled.is_(False),
                User.status == "active",
            )
        ).all()
    )
    active_anoms = len(
        db.scalars(
            select(AnomalyDetectionResult).where(
                AnomalyDetectionResult.organization_id == organization_id,
                AnomalyDetectionResult.is_anomaly.is_(True),
                AnomalyDetectionResult.false_positive_marked.is_(False),
            )
        ).all()
    )
    anom_flows = len(
        db.scalars(
            select(NetworkFlowEvent).where(
                NetworkFlowEvent.organization_id == organization_id,
                NetworkFlowEvent.is_anomalous.is_(True),
            )
        ).all()
    )

    proposed = generate_defensive_recommendations(
        critical_open_vulns=crit_vulns,
        privileged_without_mfa=priv_no_mfa,
        active_anomalies=active_anoms,
        anomalous_flows=anom_flows,
    )
    saved: list[SecurityRecommendation] = []
    for item in proposed:
        existing = db.scalar(
            select(SecurityRecommendation).where(
                SecurityRecommendation.organization_id == organization_id,
                SecurityRecommendation.category == item.category,
                SecurityRecommendation.status.in_(["proposed", "approved"]),
            )
        )
        if existing is None:
            row = SecurityRecommendation(
                organization_id=organization_id,
                category=item.category,
                priority=item.priority,
                title=item.title,
                rationale=item.rationale,
                proposed_action=item.proposed_action,
                expected_risk_reduction=item.expected_risk_reduction,
                evidence_refs=item.evidence_refs,
            )
            db.add(row)
            saved.append(row)
        else:
            existing.title = item.title
            existing.expected_risk_reduction = item.expected_risk_reduction
            existing.evidence_refs = item.evidence_refs
            saved.append(existing)

    db.commit()
    for row in saved:
        db.refresh(row)
    return [SecurityRecommendationResponse.model_validate(r, from_attributes=True) for r in saved]


def decide_recommendation(
    db: Session,
    organization_id: uuid.UUID,
    recommendation_id: uuid.UUID,
    payload: RecommendationDecisionRequest,
    *,
    actor: User,
) -> SecurityRecommendationResponse:
    rec = _rec_repo.get_or_404(db, organization_id, recommendation_id)
    if payload.decision == "executed" and rec.status != "approved":
        raise ValidationError("Recommendations must be explicitly approved before execution.")

    rec.status = payload.decision
    if payload.decision == "approved":
        rec.approved_by_email = actor.email
        rec.approved_at = datetime.now(UTC)

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        action=f"intelligence.recommendation.{payload.decision}",
        resource_type="security_recommendation",
        resource_id=str(rec.id),
    )
    db.commit()
    db.refresh(rec)
    return SecurityRecommendationResponse.model_validate(rec, from_attributes=True)


def get_risk_forecast(db: Session, organization_id: uuid.UUID) -> RiskForecastResponse:
    overview = get_soc_dashboard_overview(db, organization_id)
    pending_recs = list(
        db.scalars(
            select(SecurityRecommendation).where(
                SecurityRecommendation.organization_id == organization_id,
                SecurityRecommendation.status.in_(["proposed", "approved"]),
            )
        ).all()
    )
    gain = sum(r.expected_risk_reduction for r in pending_recs)
    result = forecast_risk_trajectory(
        current_posture_score=overview.security_health_score,
        open_critical_vulns=overview.critical_vulnerabilities,
        open_incidents=overview.open_incidents,
        pending_recommendations_reduction=gain,
    )
    return RiskForecastResponse(**result, pending_recommendations=len(pending_recs))
