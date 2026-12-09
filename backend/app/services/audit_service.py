"""Append-only security audit trail service."""

from __future__ import annotations

import uuid
from typing import Any

from sqlalchemy.orm import Session

from app.models.iam import AuditLog


def record_audit_event(
    db: Session,
    *,
    organization_id: uuid.UUID,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    actor_user_id: uuid.UUID | None = None,
    actor_email: str = "system",
    outcome: str = "success",
    source_ip: str | None = None,
    details: dict[str, Any] | None = None,
    notes: str | None = None,
) -> AuditLog:
    """Persist an immutable audit log entry inside the current DB transaction."""
    entry = AuditLog(
        organization_id=organization_id,
        actor_user_id=actor_user_id,
        actor_email=actor_email,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome=outcome,
        source_ip=source_ip,
        details=details or {},
        notes=notes,
    )
    db.add(entry)
    return entry
