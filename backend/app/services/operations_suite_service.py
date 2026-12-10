"""Services for Security Awareness, Policies, DR Readiness, SLA/Cost, Threat Hunting, and Knowledge Base."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.iam import User
from app.models.logs import SecurityEvent
from app.models.operations_suite import (
    AwarenessCampaign,
    DisasterRecoveryPlan,
    IncidentCostRecord,
    KnowledgeArticle,
    SecurityPolicy,
    ThreatHuntQuery,
    TrainingCompletion,
)
from app.repositories.base import TenantRepository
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
from app.services.audit_service import record_audit_event

_campaign_repo = TenantRepository(AwarenessCampaign, "AwarenessCampaign")
_policy_repo = TenantRepository(SecurityPolicy, "SecurityPolicy")
_hunt_repo = TenantRepository(ThreatHuntQuery, "ThreatHuntQuery")


def _campaign_to_response(row: AwarenessCampaign) -> AwarenessCampaignResponse:
    rate = round((row.completed_count / max(1, row.assigned_count)) * 100.0, 1)
    return AwarenessCampaignResponse(
        id=row.id,
        title=row.title,
        campaign_type=row.campaign_type,
        target_department=row.target_department,
        authorized_by=row.authorized_by,
        assigned_count=row.assigned_count,
        completed_count=row.completed_count,
        reported_count=row.reported_count,
        clicked_count=row.clicked_count,
        completion_rate_percent=min(100.0, rate),
        status=row.status,
        created_at=row.created_at,
    )


def create_campaign(
    db: Session,
    organization_id: uuid.UUID,
    payload: AwarenessCampaignCreate,
    *,
    actor: User,
) -> AwarenessCampaignResponse:
    row = AwarenessCampaign(
        organization_id=organization_id,
        title=payload.title,
        campaign_type=payload.campaign_type,
        target_department=payload.target_department,
        authorized_by=payload.authorized_by,
        assigned_count=payload.assigned_count,
    )
    db.add(row)
    record_audit_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        action="awareness.campaign.created",
        resource_type="awareness_campaign",
        details={"campaign_type": payload.campaign_type, "authorized_by": payload.authorized_by},
    )
    db.commit()
    db.refresh(row)
    return _campaign_to_response(row)


def list_campaigns(db: Session, organization_id: uuid.UUID) -> list[AwarenessCampaignResponse]:
    rows = db.scalars(
        select(AwarenessCampaign)
        .where(AwarenessCampaign.organization_id == organization_id)
        .order_by(AwarenessCampaign.created_at.desc())
    ).all()
    return [_campaign_to_response(r) for r in rows]


def record_training_completion(
    db: Session,
    organization_id: uuid.UUID,
    campaign_id: uuid.UUID,
    payload: TrainingCompletionCreate,
) -> TrainingCompletionResponse:
    campaign = _campaign_repo.get_or_404(db, organization_id, campaign_id)
    now = datetime.now(UTC)
    comp = TrainingCompletion(
        organization_id=organization_id,
        campaign_id=campaign.id,
        learner_email=payload.learner_email,
        score_percent=payload.score_percent,
        phishing_reported=payload.phishing_reported,
        phishing_clicked=payload.phishing_clicked,
        completed_at=now,
    )
    campaign.completed_count += 1
    if payload.phishing_reported:
        campaign.reported_count += 1
    if payload.phishing_clicked:
        campaign.clicked_count += 1
    if campaign.completed_count >= campaign.assigned_count:
        campaign.status = "completed"
    db.add(comp)
    db.commit()
    db.refresh(comp)
    return TrainingCompletionResponse.model_validate(comp, from_attributes=True)


def create_policy(
    db: Session,
    organization_id: uuid.UUID,
    payload: SecurityPolicyCreate,
    *,
    actor: User,
) -> SecurityPolicyResponse:
    row = SecurityPolicy(
        organization_id=organization_id,
        policy_code=payload.policy_code.upper(),
        title=payload.title,
        category=payload.category,
        version=payload.version,
        owner_email=actor.email,
        approval_status="draft",
        review_cadence_days=payload.review_cadence_days,
        retention_days=payload.retention_days,
        next_review_at=datetime.now(UTC) + timedelta(days=payload.review_cadence_days),
        content_summary=payload.content_summary,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return SecurityPolicyResponse.model_validate(row, from_attributes=True)


def approve_policy(
    db: Session,
    organization_id: uuid.UUID,
    policy_id: uuid.UUID,
    *,
    actor: User,
) -> SecurityPolicyResponse:
    row = _policy_repo.get_or_404(db, organization_id, policy_id)
    row.approval_status = "approved"
    record_audit_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        action="policy.approved",
        resource_type="security_policy",
        resource_id=str(row.id),
        details={"policy_code": row.policy_code, "version": row.version},
    )
    db.commit()
    db.refresh(row)
    return SecurityPolicyResponse.model_validate(row, from_attributes=True)


def list_policies(db: Session, organization_id: uuid.UUID) -> list[SecurityPolicyResponse]:
    rows = db.scalars(
        select(SecurityPolicy)
        .where(SecurityPolicy.organization_id == organization_id)
        .order_by(SecurityPolicy.policy_code.asc())
    ).all()
    return [SecurityPolicyResponse.model_validate(r, from_attributes=True) for r in rows]


def create_dr_plan(
    db: Session,
    organization_id: uuid.UUID,
    payload: DisasterRecoveryPlanCreate,
) -> DisasterRecoveryPlanResponse:
    now = datetime.now(UTC)
    if not payload.backup_encrypted or not payload.immutable_backup:
        readiness = "at_risk"
    elif payload.drill_passed:
        readiness = "ready"
    else:
        readiness = "needs_drill"
    row = DisasterRecoveryPlan(
        organization_id=organization_id,
        plan_name=payload.plan_name,
        tier=payload.tier,
        rto_minutes=payload.rto_minutes,
        rpo_minutes=payload.rpo_minutes,
        backup_encrypted=payload.backup_encrypted,
        immutable_backup=payload.immutable_backup,
        last_drill_at=now if payload.drill_passed else None,
        drill_passed=payload.drill_passed,
        readiness_status=readiness,
        notes=payload.notes,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return DisasterRecoveryPlanResponse.model_validate(row, from_attributes=True)


def list_dr_plans(db: Session, organization_id: uuid.UUID) -> list[DisasterRecoveryPlanResponse]:
    rows = db.scalars(
        select(DisasterRecoveryPlan)
        .where(DisasterRecoveryPlan.organization_id == organization_id)
        .order_by(DisasterRecoveryPlan.created_at.desc())
    ).all()
    return [DisasterRecoveryPlanResponse.model_validate(r, from_attributes=True) for r in rows]


def record_incident_cost(
    db: Session,
    organization_id: uuid.UUID,
    payload: IncidentCostCreate,
) -> IncidentCostResponse:
    total = round(
        payload.containment_cost_usd + payload.downtime_cost_usd + payload.recovery_cost_usd, 2
    )
    row = IncidentCostRecord(
        organization_id=organization_id,
        incident_ref=payload.incident_ref,
        severity=payload.severity,
        sla_target_minutes=payload.sla_target_minutes,
        actual_resolution_minutes=payload.actual_resolution_minutes,
        sla_breached=payload.actual_resolution_minutes > payload.sla_target_minutes,
        containment_cost_usd=payload.containment_cost_usd,
        downtime_cost_usd=payload.downtime_cost_usd,
        recovery_cost_usd=payload.recovery_cost_usd,
        total_cost_usd=total,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return IncidentCostResponse.model_validate(row, from_attributes=True)


def list_incident_costs(db: Session, organization_id: uuid.UUID) -> list[IncidentCostResponse]:
    rows = db.scalars(
        select(IncidentCostRecord)
        .where(IncidentCostRecord.organization_id == organization_id)
        .order_by(IncidentCostRecord.created_at.desc())
    ).all()
    return [IncidentCostResponse.model_validate(r, from_attributes=True) for r in rows]


def create_threat_hunt(
    db: Session,
    organization_id: uuid.UUID,
    payload: ThreatHuntCreate,
    *,
    actor: User,
) -> ThreatHuntResponse:
    row = ThreatHuntQuery(
        organization_id=organization_id,
        hunt_name=payload.hunt_name,
        hypothesis=payload.hypothesis,
        query_language=payload.query_language,
        query_expression=payload.query_expression,
        mitre_tactic=payload.mitre_tactic,
        executed_by_email=actor.email,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return ThreatHuntResponse.model_validate(row, from_attributes=True)


def execute_threat_hunt(
    db: Session,
    organization_id: uuid.UUID,
    hunt_id: uuid.UUID,
) -> ThreatHuntExecutionResult:
    hunt = _hunt_repo.get_or_404(db, organization_id, hunt_id)
    needle = hunt.query_expression.strip().lower()
    events = db.scalars(
        select(SecurityEvent)
        .where(SecurityEvent.organization_id == organization_id)
        .order_by(SecurityEvent.event_timestamp.desc())
        .limit(500)
    ).all()
    matched = [
        ev
        for ev in events
        if needle in ev.message.lower()
        or needle in ev.event_action.lower()
        or needle in ev.category.lower()
        or needle in (ev.process_name or "").lower()
        or needle in (ev.hostname or "").lower()
    ]
    hunt.findings_count = len(matched)
    hunt.status = "findings_detected" if matched else "clean"
    hunt.last_run_at = datetime.now(UTC)
    db.commit()
    db.refresh(hunt)
    return ThreatHuntExecutionResult(
        hunt=ThreatHuntResponse.model_validate(hunt, from_attributes=True),
        matched_event_ids=[str(ev.id) for ev in matched[:25]],
        matched_summaries=[f"[{ev.severity}] {ev.event_action}: {ev.message[:120]}" for ev in matched[:10]],
    )


def list_threat_hunts(db: Session, organization_id: uuid.UUID) -> list[ThreatHuntResponse]:
    rows = db.scalars(
        select(ThreatHuntQuery)
        .where(ThreatHuntQuery.organization_id == organization_id)
        .order_by(ThreatHuntQuery.created_at.desc())
    ).all()
    return [ThreatHuntResponse.model_validate(r, from_attributes=True) for r in rows]


def create_knowledge_article(
    db: Session,
    organization_id: uuid.UUID,
    payload: KnowledgeArticleCreate,
    *,
    actor: User,
) -> KnowledgeArticleResponse:
    row = KnowledgeArticle(
        organization_id=organization_id,
        slug=payload.slug.lower(),
        title=payload.title,
        category=payload.category,
        mitre_technique=payload.mitre_technique,
        author_email=actor.email,
        content_markdown=payload.content_markdown,
        tags=payload.tags,
    )
    db.add(row)
    db.commit()
    db.refresh(row)
    return KnowledgeArticleResponse.model_validate(row, from_attributes=True)


def list_knowledge_articles(db: Session, organization_id: uuid.UUID) -> list[KnowledgeArticleResponse]:
    rows = db.scalars(
        select(KnowledgeArticle)
        .where(KnowledgeArticle.organization_id == organization_id)
        .order_by(KnowledgeArticle.created_at.desc())
    ).all()
    return [KnowledgeArticleResponse.model_validate(r, from_attributes=True) for r in rows]
