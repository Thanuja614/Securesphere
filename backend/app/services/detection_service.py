"""Threat Detection Rule management, evaluation pipeline, and Alert Triage services."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.exceptions import ConflictError
from app.engines.sigma_engine import evaluate_sigma_rule_against_events, parse_sigma_yaml
from app.models.detection import DetectionRule, SecurityAlert
from app.models.iam import User
from app.models.logs import SecurityEvent
from app.repositories.base import TenantRepository
from app.schemas.detection import (
    AlertTriageRequest,
    BulkAlertTriageRequest,
    DetectionRuleCreate,
    DetectionRuleResponse,
    DetectionRunResponse,
    SecurityAlertResponse,
)
from app.services.audit_service import record_audit_event

_rule_repo = TenantRepository(DetectionRule, "DetectionRule")
_alert_repo = TenantRepository(SecurityAlert, "SecurityAlert")

BUILTIN_RULES = [
    {
        "name": "Brute Force Login Attempts",
        "description": "Detects repeated failed authentication attempts from a single source IP.",
        "rule_type": "threshold",
        "severity": "high",
        "mitre_tactic": "Credential Access",
        "mitre_technique": "T1110",
        "detection_logic": {
            "selection": {"category": "authentication", "outcome": "failure"},
            "group_by": "source_ip",
            "threshold": 5,
        },
    },
    {
        "name": "Suspicious Encoded PowerShell or Shell Execution",
        "description": "Flags suspicious command-line process indicators in normalized logs.",
        "rule_type": "sigma",
        "severity": "critical",
        "mitre_tactic": "Execution",
        "mitre_technique": "T1059",
        "detection_logic": {
            "selection": {"message|re": r"(powershell\s+-enc|curl\s+.*\|\s*bash|certutil\s+-urlcache)"},
            "threshold": 1,
        },
    },
    {
        "name": "Privilege Escalation Session Opened",
        "description": "Alerts on sudo/privileged escalation indicators across Linux or Windows hosts.",
        "rule_type": "sigma",
        "severity": "medium",
        "mitre_tactic": "Privilege Escalation",
        "mitre_technique": "T1548",
        "detection_logic": {
            "selection": {"message|contains": ["sudo:", "privilege escalation", "SeDebugPrivilege"]},
            "threshold": 1,
        },
    },
]


def seed_builtin_rules(db: Session, organization_id: uuid.UUID) -> list[DetectionRule]:
    """Ensure baseline defensive detection rules exist for an organization."""
    existing = {
        r.name
        for r in db.scalars(
            select(DetectionRule).where(DetectionRule.organization_id == organization_id)
        ).all()
    }
    created: list[DetectionRule] = []
    for item in BUILTIN_RULES:
        if item["name"] in existing:
            continue
        rule = DetectionRule(organization_id=organization_id, **item)
        db.add(rule)
        created.append(rule)
    if created:
        db.commit()
    return created


def create_detection_rule(
    db: Session,
    organization_id: uuid.UUID,
    payload: DetectionRuleCreate,
    *,
    actor: User,
) -> DetectionRuleResponse:
    existing = db.scalar(
        select(DetectionRule).where(
            DetectionRule.organization_id == organization_id,
            DetectionRule.name == payload.name,
        )
    )
    if existing is not None:
        raise ConflictError("Detection rule name already exists.")

    logic = dict(payload.detection_logic)
    severity = payload.severity
    if payload.sigma_yaml:
        parsed = parse_sigma_yaml(payload.sigma_yaml)
        logic = {
            "selection": parsed["detection"]["selection"],
            "threshold": int(parsed["detection"].get("threshold") or logic.get("threshold") or 1),
            "group_by": parsed["detection"].get("group_by") or logic.get("group_by"),
        }
        if parsed.get("level") in {"critical", "high", "medium", "low", "info"}:
            severity = parsed["level"]

    rule = DetectionRule(
        organization_id=organization_id,
        name=payload.name,
        description=payload.description,
        rule_type=payload.rule_type,
        sigma_yaml=payload.sigma_yaml,
        detection_logic=logic,
        severity=severity,
        mitre_tactic=payload.mitre_tactic,
        mitre_technique=payload.mitre_technique,
        is_enabled=payload.is_enabled,
    )
    db.add(rule)
    db.flush()
    record_audit_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        action="detection.rule.created",
        resource_type="detection_rule",
        resource_id=str(rule.id),
    )
    db.commit()
    db.refresh(rule)
    return DetectionRuleResponse.model_validate(rule, from_attributes=True)


def list_detection_rules(db: Session, organization_id: uuid.UUID) -> list[DetectionRuleResponse]:
    seed_builtin_rules(db, organization_id)
    rows = db.scalars(
        select(DetectionRule)
        .where(DetectionRule.organization_id == organization_id)
        .order_by(DetectionRule.created_at.desc())
    ).all()
    return [DetectionRuleResponse.model_validate(r, from_attributes=True) for r in rows]


def evaluate_detection_rules(
    db: Session,
    organization_id: uuid.UUID,
    *,
    limit_events: int = 500,
) -> DetectionRunResponse:
    """Evaluate all enabled rules over recent SecurityEvents and persist deduplicated alerts."""
    seed_builtin_rules(db, organization_id)
    rules = list(
        db.scalars(
            select(DetectionRule).where(
                DetectionRule.organization_id == organization_id,
                DetectionRule.is_enabled.is_(True),
            )
        ).all()
    )
    events = list(
        db.scalars(
            select(SecurityEvent)
            .where(SecurityEvent.organization_id == organization_id)
            .order_by(SecurityEvent.event_timestamp.desc())
            .limit(limit_events)
        ).all()
    )
    event_dicts = [
        {
            "id": str(ev.id),
            "category": ev.category,
            "event_action": ev.event_action,
            "severity": ev.severity,
            "outcome": ev.outcome,
            "actor_username": ev.actor_username,
            "source_ip": ev.source_ip,
            "destination_ip": ev.destination_ip,
            "process_name": ev.process_name,
            "hostname": ev.hostname,
            "message": ev.message,
        }
        for ev in events
    ]

    created_count = 0
    updated_count = 0
    now = datetime.now(UTC)

    for rule in rules:
        findings = evaluate_sigma_rule_against_events(
            rule_id=str(rule.id),
            rule_name=rule.name,
            severity=rule.severity,
            detection_logic=rule.detection_logic,
            events=event_dicts,
        )
        for finding in findings:
            existing = db.scalar(
                select(SecurityAlert).where(
                    SecurityAlert.organization_id == organization_id,
                    SecurityAlert.fingerprint == finding.fingerprint,
                    SecurityAlert.status.in_(["open", "triaging", "acknowledged"]),
                )
            )
            if existing is not None:
                merged_ids = sorted(set(existing.evidence_event_ids) | set(finding.event_ids))
                existing.event_count = max(len(merged_ids), len(finding.event_ids))
                existing.evidence_event_ids = merged_ids
                existing.last_seen_at = now
                existing.priority_score = max(existing.priority_score, finding.priority_score)
                updated_count += 1
            else:
                alert = SecurityAlert(
                    organization_id=organization_id,
                    rule_id=rule.id,
                    title=finding.title,
                    description=finding.description,
                    severity=finding.severity,
                    status="open",
                    fingerprint=finding.fingerprint,
                    priority_score=finding.priority_score,
                    event_count=len(finding.event_ids),
                    first_seen_at=now,
                    last_seen_at=now,
                    explanation={
                        **finding.explanation,
                        "mitre_tactic": rule.mitre_tactic,
                        "mitre_technique": rule.mitre_technique,
                    },
                    evidence_event_ids=finding.event_ids,
                )
                db.add(alert)
                rule.trigger_count += 1
                created_count += 1

    db.commit()
    return DetectionRunResponse(
        rules_evaluated=len(rules),
        events_scanned=len(events),
        alerts_created=created_count,
        alerts_updated=updated_count,
    )


def list_alerts(
    db: Session,
    organization_id: uuid.UUID,
    *,
    status_filter: str | None = None,
    severity: str | None = None,
    page: int = 1,
    page_size: int = 50,
) -> tuple[list[SecurityAlertResponse], int, int]:
    filters = []
    if status_filter:
        filters.append(SecurityAlert.status == status_filter)
    if severity:
        filters.append(SecurityAlert.severity == severity)
    rows, total, total_pages = _alert_repo.list_paginated(
        db,
        organization_id,
        page=page,
        page_size=page_size,
        extra_filters=filters,
        order_by=SecurityAlert.priority_score.desc(),
    )
    return [SecurityAlertResponse.model_validate(r, from_attributes=True) for r in rows], total, total_pages


def triage_alert(
    db: Session,
    organization_id: uuid.UUID,
    alert_id: uuid.UUID,
    payload: AlertTriageRequest,
    *,
    actor: User,
) -> SecurityAlertResponse:
    alert = _alert_repo.get_or_404(db, organization_id, alert_id)
    alert.status = payload.status
    if payload.assigned_to_user_id is not None:
        alert.assigned_to_user_id = payload.assigned_to_user_id
    if payload.status == "false_positive" and alert.rule_id is not None:
        rule = db.get(DetectionRule, alert.rule_id)
        if rule is not None:
            rule.false_positive_count += 1

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        action="detection.alert.triaged",
        resource_type="security_alert",
        resource_id=str(alert.id),
        details={"status": payload.status},
    )
    db.commit()
    db.refresh(alert)
    return SecurityAlertResponse.model_validate(alert, from_attributes=True)


def bulk_triage_alerts(
    db: Session,
    organization_id: uuid.UUID,
    payload: BulkAlertTriageRequest,
    *,
    actor: User,
) -> int:
    updated = 0
    for aid in payload.alert_ids:
        alert = db.scalar(
            select(SecurityAlert).where(
                SecurityAlert.id == aid,
                SecurityAlert.organization_id == organization_id,
            )
        )
        if alert is None:
            continue
        alert.status = payload.status
        if payload.assigned_to_user_id is not None:
            alert.assigned_to_user_id = payload.assigned_to_user_id
        updated += 1
    record_audit_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        action="detection.alert.bulk_triaged",
        resource_type="security_alert",
        details={"updated": updated, "status": payload.status},
    )
    db.commit()
    return updated
