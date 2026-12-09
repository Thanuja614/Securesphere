"""Incident response lifecycle, timeline, task checklist, evidence, and escalation service."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.models.detection import SecurityAlert
from app.models.iam import User
from app.models.incidents import Incident, IncidentEvidence, IncidentTask, IncidentTimelineEntry
from app.repositories.base import TenantRepository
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
from app.services.audit_service import record_audit_event

_inc_repo = TenantRepository(Incident, "Incident")
_SLA_HOURS = {"critical": 4, "high": 12, "medium": 48, "low": 120, "info": 168}


def _next_incident_number(db: Session, organization_id: uuid.UUID) -> str:
    count = int(
        db.scalar(
            select(func.count(Incident.id)).where(Incident.organization_id == organization_id)
        )
        or 0
    )
    return f"INC-{count + 1:04d}"


def create_incident(
    db: Session,
    organization_id: uuid.UUID,
    payload: IncidentCreateRequest,
    *,
    actor: User,
) -> IncidentDetailResponse:
    now = datetime.now(UTC)
    sla_hours = _SLA_HOURS.get(payload.severity, 48)
    incident = Incident(
        organization_id=organization_id,
        incident_number=_next_incident_number(db, organization_id),
        title=payload.title,
        summary=payload.summary,
        classification=payload.classification,
        severity=payload.severity,
        status="new",
        owner_user_id=actor.id,
        sla_due_at=now + timedelta(hours=sla_hours),
        affected_asset_ids=payload.affected_asset_ids,
        linked_alert_ids=payload.linked_alert_ids,
    )
    db.add(incident)
    db.flush()

    db.add(
        IncidentTimelineEntry(
            organization_id=organization_id,
            incident_id=incident.id,
            entry_type="created",
            actor_email=actor.email,
            summary=f"Incident {incident.incident_number} opened ({incident.severity}).",
            details={"linked_alerts": len(payload.linked_alert_ids)},
            occurred_at=now,
        )
    )

    for raw_alert_id in payload.linked_alert_ids:
        try:
            alert_uuid = uuid.UUID(raw_alert_id)
        except ValueError:
            continue
        alert = db.scalar(
            select(SecurityAlert).where(
                SecurityAlert.id == alert_uuid,
                SecurityAlert.organization_id == organization_id,
            )
        )
        if alert is not None and alert.status == "open":
            alert.status = "triaging"

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        action="incidents.created",
        resource_type="incident",
        resource_id=str(incident.id),
        details={"incident_number": incident.incident_number},
    )
    db.commit()
    db.refresh(incident)
    return get_incident_detail(db, organization_id, incident.id)


def list_incidents(
    db: Session,
    organization_id: uuid.UUID,
    *,
    status_filter: str | None = None,
    severity: str | None = None,
    page: int = 1,
    page_size: int = 25,
) -> tuple[list[IncidentResponse], int, int]:
    filters = []
    if status_filter:
        filters.append(Incident.status == status_filter)
    if severity:
        filters.append(Incident.severity == severity)
    rows, total, total_pages = _inc_repo.list_paginated(
        db,
        organization_id,
        page=page,
        page_size=page_size,
        extra_filters=filters,
    )
    return [IncidentResponse.model_validate(r, from_attributes=True) for r in rows], total, total_pages


def get_incident_detail(
    db: Session,
    organization_id: uuid.UUID,
    incident_id: uuid.UUID,
) -> IncidentDetailResponse:
    inc = _inc_repo.get_or_404(db, organization_id, incident_id)
    return IncidentDetailResponse(
        id=inc.id,
        incident_number=inc.incident_number,
        title=inc.title,
        summary=inc.summary,
        classification=inc.classification,
        severity=inc.severity,
        status=inc.status,
        escalation_level=inc.escalation_level,
        owner_user_id=inc.owner_user_id,
        sla_due_at=inc.sla_due_at,
        resolved_at=inc.resolved_at,
        root_cause=inc.root_cause,
        lessons_learned=inc.lessons_learned,
        affected_asset_ids=inc.affected_asset_ids,
        linked_alert_ids=inc.linked_alert_ids,
        created_at=inc.created_at,
        tasks=[IncidentTaskResponse.model_validate(t, from_attributes=True) for t in inc.tasks],
        timeline_entries=[
            IncidentTimelineResponse.model_validate(e, from_attributes=True)
            for e in inc.timeline_entries
        ],
        evidence_items=[
            IncidentEvidenceResponse.model_validate(ev, from_attributes=True)
            for ev in inc.evidence_items
        ],
    )


def update_incident(
    db: Session,
    organization_id: uuid.UUID,
    incident_id: uuid.UUID,
    payload: IncidentUpdateRequest,
    *,
    actor: User,
) -> IncidentDetailResponse:
    inc = _inc_repo.get_or_404(db, organization_id, incident_id)
    old_status = inc.status
    for field, value in payload.model_dump(exclude_none=True).items():
        setattr(inc, field, value)

    now = datetime.now(UTC)
    if payload.status == "closed" and inc.resolved_at is None:
        inc.resolved_at = now
    if payload.status and payload.status != old_status:
        db.add(
            IncidentTimelineEntry(
                organization_id=organization_id,
                incident_id=inc.id,
                entry_type="status_change",
                actor_email=actor.email,
                summary=f"Status transitioned from {old_status} to {payload.status}.",
                occurred_at=now,
            )
        )
    record_audit_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        action="incidents.updated",
        resource_type="incident",
        resource_id=str(inc.id),
        details=payload.model_dump(exclude_none=True, mode="json"),
    )
    db.commit()
    return get_incident_detail(db, organization_id, inc.id)


def escalate_incident(
    db: Session,
    organization_id: uuid.UUID,
    incident_id: uuid.UUID,
    *,
    reason: str,
    actor: User,
) -> IncidentDetailResponse:
    inc = _inc_repo.get_or_404(db, organization_id, incident_id)
    inc.escalation_level = min(5, inc.escalation_level + 1)
    now = datetime.now(UTC)
    db.add(
        IncidentTimelineEntry(
            organization_id=organization_id,
            incident_id=inc.id,
            entry_type="escalation",
            actor_email=actor.email,
            summary=f"Escalated to Tier {inc.escalation_level}: {reason}",
            occurred_at=now,
        )
    )
    record_audit_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        action="incidents.escalated",
        resource_type="incident",
        resource_id=str(inc.id),
        details={"level": inc.escalation_level, "reason": reason},
    )
    db.commit()
    return get_incident_detail(db, organization_id, inc.id)


def add_task(
    db: Session,
    organization_id: uuid.UUID,
    incident_id: uuid.UUID,
    payload: IncidentTaskCreate,
) -> IncidentTaskResponse:
    inc = _inc_repo.get_or_404(db, organization_id, incident_id)
    task = IncidentTask(
        organization_id=organization_id,
        incident_id=inc.id,
        title=payload.title,
        assignee_email=payload.assignee_email,
    )
    db.add(task)
    db.commit()
    db.refresh(task)
    return IncidentTaskResponse.model_validate(task, from_attributes=True)


def update_task(
    db: Session,
    organization_id: uuid.UUID,
    incident_id: uuid.UUID,
    task_id: uuid.UUID,
    payload: IncidentTaskUpdate,
) -> IncidentTaskResponse:
    _inc_repo.get_or_404(db, organization_id, incident_id)
    task = db.scalar(
        select(IncidentTask).where(
            IncidentTask.id == task_id,
            IncidentTask.incident_id == incident_id,
            IncidentTask.organization_id == organization_id,
        )
    )
    if task is None:
        from app.core.exceptions import NotFoundError

        raise NotFoundError("Incident task not found.")
    task.status = payload.status
    if payload.status == "done":
        task.completed_at = datetime.now(UTC)
    db.commit()
    db.refresh(task)
    return IncidentTaskResponse.model_validate(task, from_attributes=True)


def add_timeline_note(
    db: Session,
    organization_id: uuid.UUID,
    incident_id: uuid.UUID,
    payload: IncidentTimelineCreate,
    *,
    actor: User,
) -> IncidentTimelineResponse:
    inc = _inc_repo.get_or_404(db, organization_id, incident_id)
    entry = IncidentTimelineEntry(
        organization_id=organization_id,
        incident_id=inc.id,
        entry_type=payload.entry_type,
        actor_email=actor.email,
        summary=payload.summary,
        details=payload.details,
        occurred_at=datetime.now(UTC),
    )
    db.add(entry)
    db.commit()
    db.refresh(entry)
    return IncidentTimelineResponse.model_validate(entry, from_attributes=True)


def add_evidence(
    db: Session,
    organization_id: uuid.UUID,
    incident_id: uuid.UUID,
    payload: IncidentEvidenceCreate,
    *,
    actor: User,
) -> IncidentEvidenceResponse:
    inc = _inc_repo.get_or_404(db, organization_id, incident_id)
    ev = IncidentEvidence(
        organization_id=organization_id,
        incident_id=inc.id,
        evidence_type=payload.evidence_type,
        reference_uri=payload.reference_uri,
        sha256_hash=payload.sha256_hash,
        collected_by_email=actor.email,
        notes=payload.notes,
    )
    db.add(ev)
    db.add(
        IncidentTimelineEntry(
            organization_id=organization_id,
            incident_id=inc.id,
            entry_type="evidence",
            actor_email=actor.email,
            summary=f"Attached evidence ({payload.evidence_type}): {payload.reference_uri}",
            occurred_at=datetime.now(UTC),
        )
    )
    db.commit()
    db.refresh(ev)
    return IncidentEvidenceResponse.model_validate(ev, from_attributes=True)


def get_incident_metrics(db: Session, organization_id: uuid.UUID) -> IncidentMetricsResponse:
    rows = list(db.scalars(select(Incident).where(Incident.organization_id == organization_id)).all())
    closed = [i for i in rows if i.status == "closed"]
    open_list = [i for i in rows if i.status != "closed"]

    durations: list[float] = []
    for inc in closed:
        if inc.resolved_at is not None and inc.created_at is not None:
            res = inc.resolved_at if inc.resolved_at.tzinfo else inc.resolved_at.replace(tzinfo=UTC)
            crt = inc.created_at if inc.created_at.tzinfo else inc.created_at.replace(tzinfo=UTC)
            durations.append(max(0.0, (res - crt).total_seconds() / 3600.0))

    mttr = round(sum(durations) / len(durations), 2) if durations else 0.0
    by_sev: dict[str, int] = {}
    for inc in rows:
        by_sev[inc.severity] = by_sev.get(inc.severity, 0) + 1

    return IncidentMetricsResponse(
        total_incidents=len(rows),
        open_incidents=len(open_list),
        closed_incidents=len(closed),
        mean_time_to_resolve_hours=mttr,
        by_severity=by_sev,
    )
