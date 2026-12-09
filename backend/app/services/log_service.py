"""Security log ingestion, normalization, search, retention, and analytics service."""

from __future__ import annotations

import uuid
from collections import Counter
from datetime import UTC, datetime, timedelta

from sqlalchemy import delete, func, or_, select
from sqlalchemy.orm import Session

from app.core.exceptions import ConflictError
from app.engines.log_parser import parse_logs_by_format
from app.models.iam import User
from app.models.logs import LogSource, SecurityEvent
from app.repositories.base import TenantRepository
from app.schemas.logs import (
    LogIngestRequest,
    LogIngestResponse,
    LogSourceCreate,
    LogSourceResponse,
    LogStatsResponse,
    SecurityEventResponse,
)
from app.services.audit_service import record_audit_event

_source_repo = TenantRepository(LogSource, "LogSource")
_event_repo = TenantRepository(SecurityEvent, "SecurityEvent")


def create_log_source(
    db: Session,
    organization_id: uuid.UUID,
    payload: LogSourceCreate,
    *,
    actor: User,
) -> LogSourceResponse:
    existing = db.scalar(
        select(LogSource).where(
            LogSource.organization_id == organization_id,
            LogSource.name == payload.name,
        )
    )
    if existing is not None:
        raise ConflictError("Log source name already exists.")
    source = LogSource(
        organization_id=organization_id,
        name=payload.name,
        source_type=payload.source_type,
        ingestion_format=payload.ingestion_format,
        retention_days=payload.retention_days,
    )
    db.add(source)
    db.flush()
    record_audit_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        action="logs.source.created",
        resource_type="log_source",
        resource_id=str(source.id),
    )
    db.commit()
    db.refresh(source)
    return LogSourceResponse.model_validate(source, from_attributes=True)


def list_log_sources(db: Session, organization_id: uuid.UUID) -> list[LogSourceResponse]:
    rows = db.scalars(
        select(LogSource)
        .where(LogSource.organization_id == organization_id)
        .order_by(LogSource.created_at.desc())
    ).all()
    return [LogSourceResponse.model_validate(r, from_attributes=True) for r in rows]


def ingest_logs(
    db: Session,
    organization_id: uuid.UUID,
    payload: LogIngestRequest,
) -> LogIngestResponse:
    source: LogSource | None = None
    if payload.log_source_id is not None:
        source = _source_repo.get_or_404(db, organization_id, payload.log_source_id)

    parsed = parse_logs_by_format(payload.log_format, payload.raw_payload)
    created_rows: list[SecurityEvent] = []
    cat_counts: Counter[str] = Counter()

    for item in parsed:
        row = SecurityEvent(
            organization_id=organization_id,
            log_source_id=source.id if source else None,
            event_timestamp=item.event_timestamp,
            category=item.category,
            event_action=item.event_action,
            severity=item.severity,
            outcome=item.outcome,
            actor_username=item.actor_username,
            source_ip=item.source_ip,
            destination_ip=item.destination_ip,
            destination_port=item.destination_port,
            protocol=item.protocol,
            process_name=item.process_name,
            hostname=item.hostname,
            message=item.message,
            raw_payload=item.raw_payload,
            tags=item.tags,
        )
        db.add(row)
        created_rows.append(row)
        cat_counts[item.category] += 1

    if source is not None and created_rows:
        source.events_ingested += len(created_rows)
        source.last_event_at = datetime.now(UTC)

    db.commit()
    for row in created_rows:
        db.refresh(row)

    return LogIngestResponse(
        ingested_count=len(created_rows),
        categories=dict(cat_counts),
        events=[SecurityEventResponse.model_validate(r, from_attributes=True) for r in created_rows],
    )


def search_security_events(
    db: Session,
    organization_id: uuid.UUID,
    *,
    query: str | None = None,
    category: str | None = None,
    severity: str | None = None,
    source_ip: str | None = None,
    actor_username: str | None = None,
    page: int = 1,
    page_size: int = 50,
) -> tuple[list[SecurityEventResponse], int, int]:
    filters = []
    if query:
        pattern = f"%{query.strip()}%"
        filters.append(
            or_(
                SecurityEvent.message.ilike(pattern),
                SecurityEvent.event_action.ilike(pattern),
                SecurityEvent.hostname.ilike(pattern),
            )
        )
    if category:
        filters.append(SecurityEvent.category == category)
    if severity:
        filters.append(SecurityEvent.severity == severity)
    if source_ip:
        filters.append(SecurityEvent.source_ip == source_ip)
    if actor_username:
        filters.append(SecurityEvent.actor_username == actor_username)

    rows, total, total_pages = _event_repo.list_paginated(
        db,
        organization_id,
        page=page,
        page_size=page_size,
        extra_filters=filters,
        order_by=SecurityEvent.event_timestamp.desc(),
    )
    return [SecurityEventResponse.model_validate(r, from_attributes=True) for r in rows], total, total_pages


def get_log_stats(db: Session, organization_id: uuid.UUID) -> LogStatsResponse:
    total = int(
        db.scalar(
            select(func.count(SecurityEvent.id)).where(
                SecurityEvent.organization_id == organization_id
            )
        )
        or 0
    )
    sev_rows = db.execute(
        select(SecurityEvent.severity, func.count(SecurityEvent.id))
        .where(SecurityEvent.organization_id == organization_id)
        .group_by(SecurityEvent.severity)
    ).all()
    cat_rows = db.execute(
        select(SecurityEvent.category, func.count(SecurityEvent.id))
        .where(SecurityEvent.organization_id == organization_id)
        .group_by(SecurityEvent.category)
    ).all()
    active_sources = int(
        db.scalar(
            select(func.count(LogSource.id)).where(
                LogSource.organization_id == organization_id,
                LogSource.is_active.is_(True),
            )
        )
        or 0
    )
    return LogStatsResponse(
        total_events=total,
        by_severity={str(k): int(v) for k, v in sev_rows},
        by_category={str(k): int(v) for k, v in cat_rows},
        active_sources=active_sources,
    )


def enforce_retention_policies(db: Session, organization_id: uuid.UUID) -> int:
    """Purge events older than their LogSource retention window."""
    sources = db.scalars(select(LogSource).where(LogSource.organization_id == organization_id)).all()
    deleted_total = 0
    now = datetime.now(UTC)
    for src in sources:
        cutoff = now - timedelta(days=src.retention_days)
        res = db.execute(
            delete(SecurityEvent).where(
                SecurityEvent.organization_id == organization_id,
                SecurityEvent.log_source_id == src.id,
                SecurityEvent.event_timestamp < cutoff,
            )
        )
        deleted_total += int(res.rowcount or 0)
    db.commit()
    return deleted_total
