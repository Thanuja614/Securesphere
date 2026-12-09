"""SOC Operations Dashboard metrics aggregation service."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.engines.posture_engine import compute_security_posture
from app.models.assets import Asset
from app.models.detection import SecurityAlert
from app.models.iam import AuditLog, User
from app.models.incidents import Incident
from app.models.logs import SecurityEvent
from app.models.vulnerabilities import AssetVulnerability
from app.schemas.dashboard import DashboardOverviewResponse


def get_soc_dashboard_overview(db: Session, organization_id: uuid.UUID) -> DashboardOverviewResponse:
    total_assets = int(
        db.scalar(
            select(func.count(Asset.id)).where(
                Asset.organization_id == organization_id,
                Asset.is_deleted.is_(False),
            )
        )
        or 0
    )
    quarantined_assets = int(
        db.scalar(
            select(func.count(Asset.id)).where(
                Asset.organization_id == organization_id,
                Asset.is_deleted.is_(False),
                Asset.lifecycle_state == "quarantined",
            )
        )
        or 0
    )

    alerts = list(
        db.scalars(select(SecurityAlert).where(SecurityAlert.organization_id == organization_id)).all()
    )
    open_alerts_list = [a for a in alerts if a.status in {"open", "triaging", "acknowledged"}]
    critical_open_alerts = sum(1 for a in open_alerts_list if a.severity == "critical")
    alert_sev_dist: dict[str, int] = {"critical": 0, "high": 0, "medium": 0, "low": 0, "info": 0}
    for alert in open_alerts_list:
        alert_sev_dist[alert.severity] = alert_sev_dist.get(alert.severity, 0) + 1

    open_incidents = int(
        db.scalar(
            select(func.count(Incident.id)).where(
                Incident.organization_id == organization_id,
                Incident.status != "closed",
            )
        )
        or 0
    )

    findings = list(
        db.scalars(
            select(AssetVulnerability).where(AssetVulnerability.organization_id == organization_id)
        ).all()
    )
    open_vulns = [f for f in findings if f.status in {"open", "in_progress"}]
    crit_vulns = sum(1 for f in open_vulns if f.vulnerability.severity == "critical")
    high_vulns = sum(1 for f in open_vulns if f.vulnerability.severity == "high")

    total_events = int(
        db.scalar(
            select(func.count(SecurityEvent.id)).where(SecurityEvent.organization_id == organization_id)
        )
        or 0
    )
    failed_auth = int(
        db.scalar(
            select(func.count(SecurityEvent.id)).where(
                SecurityEvent.organization_id == organization_id,
                SecurityEvent.category == "authentication",
                SecurityEvent.outcome == "failure",
            )
        )
        or 0
    )
    cat_rows = db.execute(
        select(SecurityEvent.category, func.count(SecurityEvent.id))
        .where(SecurityEvent.organization_id == organization_id)
        .group_by(SecurityEvent.category)
    ).all()

    active_users = list(
        db.scalars(
            select(User).where(User.organization_id == organization_id, User.status == "active")
        ).all()
    )
    mfa_pct = (
        (sum(1 for u in active_users if u.mfa_enabled) / len(active_users)) * 100.0
        if active_users
        else 100.0
    )

    posture = compute_security_posture(
        critical_open_vulns=crit_vulns,
        high_open_vulns=high_vulns,
        open_incidents=open_incidents,
        open_critical_alerts=critical_open_alerts,
        mfa_adoption_percent=mfa_pct,
        total_assets=total_assets,
        quarantined_assets=quarantined_assets,
    )

    recent_logs = db.scalars(
        select(AuditLog)
        .where(AuditLog.organization_id == organization_id)
        .order_by(AuditLog.created_at.desc())
        .limit(8)
    ).all()
    recent_activities = [
        {
            "id": str(log.id),
            "action": log.action,
            "actor_email": log.actor_email,
            "resource_type": log.resource_type,
            "outcome": log.outcome,
            "created_at": log.created_at.isoformat(),
        }
        for log in recent_logs
    ]

    return DashboardOverviewResponse(
        security_health_score=posture.overall_score,
        posture_grade=posture.grade,
        pillar_scores=posture.pillar_scores,
        methodology_notes=posture.methodology_notes,
        total_assets=total_assets,
        open_alerts=len(open_alerts_list),
        critical_alerts=critical_open_alerts,
        open_incidents=open_incidents,
        open_vulnerabilities=len(open_vulns),
        critical_vulnerabilities=crit_vulns,
        total_events=total_events,
        failed_auth_events=failed_auth,
        alert_severity_distribution=alert_sev_dist,
        event_category_distribution={str(k): int(v) for k, v in cat_rows},
        recent_activities=recent_activities,
        generated_at=datetime.now(UTC),
    )
