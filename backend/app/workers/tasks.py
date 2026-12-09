"""Background worker tasks for detection, log retention, intel expiry, and ML scoring."""

from __future__ import annotations

from sqlalchemy import select

from app.db.session import session_scope
from app.models.organization import Organization
from app.services import detection_service, log_service, threat_intel_service
from app.workers.celery_app import celery_app


@celery_app.task(name="app.workers.tasks.evaluate_all_orgs_detection")
def evaluate_all_orgs_detection() -> dict[str, int]:
    """Evaluate active detection rules across all active tenant organizations."""
    total_created = 0
    orgs_processed = 0
    with session_scope() as db:
        orgs = db.scalars(select(Organization).where(Organization.is_active.is_(True))).all()
        for org in orgs:
            res = detection_service.evaluate_detection_rules(db, org.id)
            total_created += res.alerts_created
            orgs_processed += 1
    return {"orgs_processed": orgs_processed, "alerts_created": total_created}


@celery_app.task(name="app.workers.tasks.expire_all_orgs_intel")
def expire_all_orgs_intel() -> dict[str, int]:
    """Deactivate expired threat intelligence indicators across active organizations."""
    total_expired = 0
    with session_scope() as db:
        orgs = db.scalars(select(Organization).where(Organization.is_active.is_(True))).all()
        for org in orgs:
            total_expired += threat_intel_service.expire_stale_indicators(db, org.id)
    return {"expired_indicators": total_expired}


@celery_app.task(name="app.workers.tasks.enforce_all_orgs_retention")
def enforce_all_orgs_retention() -> dict[str, int]:
    """Prune security logs exceeding configured LogSource retention windows."""
    total_purged = 0
    with session_scope() as db:
        orgs = db.scalars(select(Organization).where(Organization.is_active.is_(True))).all()
        for org in orgs:
            total_purged += log_service.enforce_retention_policies(db, org.id)
    return {"purged_events": total_purged}
