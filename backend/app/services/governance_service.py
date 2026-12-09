"""Compliance Framework readiness, Approval-Gated Playbooks, and Executive Summary services."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.exceptions import ConflictError, ValidationError
from app.models.governance import AutomationPlaybook, ComplianceControl, PlaybookExecution
from app.models.iam import User
from app.repositories.base import TenantRepository
from app.schemas.governance import (
    ComplianceControlResponse,
    ComplianceControlUpdate,
    ComplianceFrameworkSummary,
    ExecutiveSummaryResponse,
    PlaybookCreateRequest,
    PlaybookExecutionResponse,
    PlaybookResponse,
)
from app.services.audit_service import record_audit_event
from app.services.dashboard_service import get_soc_dashboard_overview
from app.services.incident_service import get_incident_metrics

_ctrl_repo = TenantRepository(ComplianceControl, "ComplianceControl")
_pb_repo = TenantRepository(AutomationPlaybook, "AutomationPlaybook")
_exec_repo = TenantRepository(PlaybookExecution, "PlaybookExecution")

BASELINE_CONTROLS = [
    ("ISO_27001", "A.5.15", "Access Control Policy & RBAC Enforcement", "Identity", "implemented"),
    ("ISO_27001", "A.8.8", "Management of Technical Vulnerabilities", "Exposure", "partial"),
    ("NIST_CSF", "DE.CM-1", "Network and Telemetry Continuous Monitoring", "Detection", "implemented"),
    ("NIST_CSF", "RS.MI-2", "Incident Containment and Escalation Workflows", "Response", "implemented"),
    ("CIS_V8", "CIS-6.3", "Require MFA for All Administrative Access", "Identity", "partial"),
    ("CIS_V8", "CIS-8.2", "Collect and Retain Normalized Audit Logs", "Logging", "implemented"),
    ("SOC_2", "CC6.1", "Logical Access Security and Session Revocation", "Identity", "implemented"),
    ("SOC_2", "CC7.2", "Anomaly Monitoring and Alert Correlation", "Monitoring", "partial"),
]


def _ensure_baseline_controls(db: Session, organization_id: uuid.UUID) -> None:
    existing = {
        (c.framework, c.control_code)
        for c in db.scalars(
            select(ComplianceControl).where(ComplianceControl.organization_id == organization_id)
        ).all()
    }
    added = False
    for fw, code, title, cat, status_val in BASELINE_CONTROLS:
        if (fw, code) in existing:
            continue
        db.add(
            ComplianceControl(
                organization_id=organization_id,
                framework=fw,
                control_code=code,
                title=title,
                category=cat,
                implementation_status=status_val,
                evidence_summary="Mapped to SecureSphere platform telemetry.",
            )
        )
        added = True
    if added:
        db.commit()


def list_compliance_controls(
    db: Session,
    organization_id: uuid.UUID,
    *,
    framework: str | None = None,
) -> list[ComplianceControlResponse]:
    _ensure_baseline_controls(db, organization_id)
    stmt = select(ComplianceControl).where(ComplianceControl.organization_id == organization_id)
    if framework:
        stmt = stmt.where(ComplianceControl.framework == framework)
    rows = db.scalars(stmt.order_by(ComplianceControl.framework, ComplianceControl.control_code)).all()
    return [ComplianceControlResponse.model_validate(r, from_attributes=True) for r in rows]


def update_compliance_control(
    db: Session,
    organization_id: uuid.UUID,
    control_id: uuid.UUID,
    payload: ComplianceControlUpdate,
    *,
    actor: User,
) -> ComplianceControlResponse:
    ctrl = _ctrl_repo.get_or_404(db, organization_id, control_id)
    ctrl.implementation_status = payload.implementation_status
    if payload.evidence_summary is not None:
        ctrl.evidence_summary = payload.evidence_summary
    if payload.owner_email is not None:
        ctrl.owner_email = payload.owner_email
    record_audit_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        action="compliance.control.updated",
        resource_type="compliance_control",
        resource_id=str(ctrl.id),
        details={"status": payload.implementation_status},
    )
    db.commit()
    db.refresh(ctrl)
    return ComplianceControlResponse.model_validate(ctrl, from_attributes=True)


def get_compliance_summary(
    db: Session,
    organization_id: uuid.UUID,
) -> list[ComplianceFrameworkSummary]:
    _ensure_baseline_controls(db, organization_id)
    rows = list(
        db.scalars(
            select(ComplianceControl).where(ComplianceControl.organization_id == organization_id)
        ).all()
    )
    frameworks = sorted({r.framework for r in rows})
    summaries: list[ComplianceFrameworkSummary] = []
    for fw in frameworks:
        fw_rows = [r for r in rows if r.framework == fw]
        impl = sum(1 for r in fw_rows if r.implementation_status == "implemented")
        part = sum(1 for r in fw_rows if r.implementation_status == "partial")
        gaps = sum(1 for r in fw_rows if r.implementation_status == "gap")
        score = ((impl + part * 0.5) / len(fw_rows)) * 100.0 if fw_rows else 0.0
        summaries.append(
            ComplianceFrameworkSummary(
                framework=fw,
                total_controls=len(fw_rows),
                implemented=impl,
                partial=part,
                gaps=gaps,
                readiness_percent=round(score, 1),
            )
        )
    return summaries


def create_playbook(
    db: Session,
    organization_id: uuid.UUID,
    payload: PlaybookCreateRequest,
    *,
    actor: User,
) -> PlaybookResponse:
    existing = db.scalar(
        select(AutomationPlaybook).where(
            AutomationPlaybook.organization_id == organization_id,
            AutomationPlaybook.name == payload.name,
        )
    )
    if existing is not None:
        raise ConflictError("Playbook name already exists.")
    pb = AutomationPlaybook(
        organization_id=organization_id,
        name=payload.name,
        description=payload.description,
        trigger_type=payload.trigger_type,
        requires_approval=payload.requires_approval,
        actions=payload.actions,
    )
    db.add(pb)
    db.flush()
    record_audit_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        action="playbooks.created",
        resource_type="automation_playbook",
        resource_id=str(pb.id),
    )
    db.commit()
    db.refresh(pb)
    return PlaybookResponse.model_validate(pb, from_attributes=True)


def list_playbooks(db: Session, organization_id: uuid.UUID) -> list[PlaybookResponse]:
    rows = db.scalars(
        select(AutomationPlaybook)
        .where(AutomationPlaybook.organization_id == organization_id)
        .order_by(AutomationPlaybook.created_at.desc())
    ).all()
    return [PlaybookResponse.model_validate(r, from_attributes=True) for r in rows]


def _run_playbook_steps(pb: AutomationPlaybook, actor_email: str) -> list[dict]:
    now_iso = datetime.now(UTC).isoformat()
    return [
        {
            "step": idx + 1,
            "action_type": act.get("type", "notify"),
            "target": act.get("target", "soc-queue"),
            "status": "completed",
            "executed_by": actor_email,
            "timestamp": now_iso,
        }
        for idx, act in enumerate(pb.actions)
    ]


def trigger_playbook(
    db: Session,
    organization_id: uuid.UUID,
    playbook_id: uuid.UUID,
    *,
    actor: User,
) -> PlaybookExecutionResponse:
    pb = _pb_repo.get_or_404(db, organization_id, playbook_id)
    now = datetime.now(UTC)
    if pb.requires_approval:
        exec_row = PlaybookExecution(
            organization_id=organization_id,
            playbook_id=pb.id,
            status="awaiting_approval",
            triggered_by_email=actor.email,
            audit_steps=[{"step": 0, "status": "awaiting_human_approval", "timestamp": now.isoformat()}],
        )
    else:
        steps = _run_playbook_steps(pb, actor.email)
        pb.execution_count += 1
        exec_row = PlaybookExecution(
            organization_id=organization_id,
            playbook_id=pb.id,
            status="executed",
            triggered_by_email=actor.email,
            approved_by_email=actor.email,
            audit_steps=steps,
            executed_at=now,
        )
    db.add(exec_row)
    db.commit()
    db.refresh(exec_row)
    return PlaybookExecutionResponse.model_validate(exec_row, from_attributes=True)


def approve_playbook_execution(
    db: Session,
    organization_id: uuid.UUID,
    execution_id: uuid.UUID,
    *,
    actor: User,
) -> PlaybookExecutionResponse:
    exec_row = _exec_repo.get_or_404(db, organization_id, execution_id)
    if exec_row.status != "awaiting_approval":
        raise ValidationError("Execution is not awaiting approval.")
    pb = _pb_repo.get_or_404(db, organization_id, exec_row.playbook_id)
    now = datetime.now(UTC)
    exec_row.status = "executed"
    exec_row.approved_by_email = actor.email
    exec_row.executed_at = now
    exec_row.audit_steps = [*exec_row.audit_steps, *_run_playbook_steps(pb, actor.email)]
    pb.execution_count += 1
    record_audit_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        action="playbooks.execution.approved",
        resource_type="playbook_execution",
        resource_id=str(exec_row.id),
    )
    db.commit()
    db.refresh(exec_row)
    return PlaybookExecutionResponse.model_validate(exec_row, from_attributes=True)


def get_executive_summary(
    db: Session,
    organization_id: uuid.UUID,
) -> ExecutiveSummaryResponse:
    overview = get_soc_dashboard_overview(db, organization_id)
    ir_metrics = get_incident_metrics(db, organization_id)
    compliance = get_compliance_summary(db, organization_id)
    top_risks = list(overview.methodology_notes)
    return ExecutiveSummaryResponse(
        security_health_score=overview.security_health_score,
        posture_grade=overview.posture_grade,
        open_incidents=overview.open_incidents,
        mean_time_to_resolve_hours=ir_metrics.mean_time_to_resolve_hours,
        critical_vulnerabilities=overview.critical_vulnerabilities,
        compliance_readiness=compliance,
        top_risks=top_risks,
        generated_at=datetime.now(UTC),
    )
