"""Threat Intelligence indicator management, STIX import/export, expiry, and lookup service."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core.exceptions import ConflictError
from app.engines.stix_engine import compute_indicator_age_days, export_stix_bundle, parse_stix_bundle
from app.models.iam import User
from app.models.threat_intel import IndicatorRelationship, ThreatIndicator
from app.repositories.base import TenantRepository
from app.schemas.threat_intel import (
    IndicatorRelationshipCreate,
    ReputationLookupResponse,
    StixImportRequest,
    ThreatIndicatorCreate,
    ThreatIndicatorResponse,
)
from app.services.audit_service import record_audit_event

_intel_repo = TenantRepository(ThreatIndicator, "ThreatIndicator")


def _to_response(row: ThreatIndicator) -> ThreatIndicatorResponse:
    return ThreatIndicatorResponse(
        id=row.id,
        indicator_type=row.indicator_type,
        value=row.value,
        threat_type=row.threat_type,
        confidence_score=row.confidence_score,
        reliability=row.reliability,
        source_name=row.source_name,
        tlp=row.tlp,
        stix_id=row.stix_id,
        description=row.description,
        tags=row.tags,
        valid_from=row.valid_from,
        expires_at=row.expires_at,
        is_active=row.is_active,
        age_days=compute_indicator_age_days(row.valid_from),
        created_at=row.created_at,
    )


def create_indicator(
    db: Session,
    organization_id: uuid.UUID,
    payload: ThreatIndicatorCreate,
    *,
    actor: User,
) -> ThreatIndicatorResponse:
    val_norm = payload.value.strip().lower() if payload.indicator_type != "url" else payload.value.strip()
    existing = db.scalar(
        select(ThreatIndicator).where(
            ThreatIndicator.organization_id == organization_id,
            ThreatIndicator.indicator_type == payload.indicator_type,
            ThreatIndicator.value == val_norm,
        )
    )
    if existing is not None:
        raise ConflictError("Threat indicator already exists.", details={"value": val_norm})

    ind = ThreatIndicator(
        organization_id=organization_id,
        indicator_type=payload.indicator_type,
        value=val_norm,
        threat_type=payload.threat_type,
        confidence_score=payload.confidence_score,
        reliability=payload.reliability,
        source_name=payload.source_name,
        tlp=payload.tlp,
        description=payload.description,
        tags=payload.tags,
        valid_from=datetime.now(UTC),
        expires_at=payload.expires_at,
    )
    db.add(ind)
    db.flush()
    record_audit_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        action="intel.indicator.created",
        resource_type="threat_indicator",
        resource_id=str(ind.id),
        details={"type": ind.indicator_type, "value": ind.value},
    )
    db.commit()
    db.refresh(ind)
    return _to_response(ind)


def import_stix_bundle(
    db: Session,
    organization_id: uuid.UUID,
    payload: StixImportRequest,
    *,
    actor: User,
) -> dict[str, int]:
    parsed_indicators, parsed_rels = parse_stix_bundle(payload.bundle)
    inserted = 0
    updated = 0
    stix_id_to_uuid: dict[str, uuid.UUID] = {}

    for item in parsed_indicators:
        existing = db.scalar(
            select(ThreatIndicator).where(
                ThreatIndicator.organization_id == organization_id,
                ThreatIndicator.indicator_type == item.indicator_type,
                ThreatIndicator.value == item.value,
            )
        )
        if existing is None:
            ind = ThreatIndicator(
                organization_id=organization_id,
                indicator_type=item.indicator_type,
                value=item.value,
                threat_type=item.threat_type,
                confidence_score=item.confidence,
                reliability=payload.reliability,
                source_name=payload.source_name,
                tlp=payload.tlp,
                stix_id=item.stix_id,
                description=item.description,
                tags=item.labels,
                valid_from=item.valid_from,
                expires_at=item.expires_at,
            )
            db.add(ind)
            db.flush()
            stix_id_to_uuid[item.stix_id] = ind.id
            inserted += 1
        else:
            existing.confidence_score = max(existing.confidence_score, item.confidence)
            existing.stix_id = item.stix_id
            stix_id_to_uuid[item.stix_id] = existing.id
            updated += 1

    rels_created = 0
    for src_stix, tgt_stix, rel_type in parsed_rels:
        src_uuid = stix_id_to_uuid.get(src_stix)
        tgt_uuid = stix_id_to_uuid.get(tgt_stix)
        if src_uuid and tgt_uuid and src_uuid != tgt_uuid:
            exists_rel = db.scalar(
                select(IndicatorRelationship).where(
                    IndicatorRelationship.source_indicator_id == src_uuid,
                    IndicatorRelationship.target_indicator_id == tgt_uuid,
                    IndicatorRelationship.relationship_type == rel_type,
                )
            )
            if exists_rel is None:
                db.add(
                    IndicatorRelationship(
                        organization_id=organization_id,
                        source_indicator_id=src_uuid,
                        target_indicator_id=tgt_uuid,
                        relationship_type=rel_type,
                    )
                )
                rels_created += 1

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        action="intel.stix.imported",
        resource_type="threat_indicator",
        details={"inserted": inserted, "updated": updated, "relationships": rels_created},
    )
    db.commit()
    return {"inserted": inserted, "updated": updated, "relationships_created": rels_created}


def list_indicators(
    db: Session,
    organization_id: uuid.UUID,
    *,
    query: str | None = None,
    indicator_type: str | None = None,
    active_only: bool = True,
    page: int = 1,
    page_size: int = 50,
) -> tuple[list[ThreatIndicatorResponse], int, int]:
    filters = []
    if active_only:
        filters.append(ThreatIndicator.is_active.is_(True))
    if indicator_type:
        filters.append(ThreatIndicator.indicator_type == indicator_type)
    if query:
        pattern = f"%{query.strip().lower()}%"
        filters.append(or_(ThreatIndicator.value.ilike(pattern), ThreatIndicator.threat_type.ilike(pattern)))

    rows, total, total_pages = _intel_repo.list_paginated(
        db,
        organization_id,
        page=page,
        page_size=page_size,
        extra_filters=filters,
        order_by=ThreatIndicator.confidence_score.desc(),
    )
    return [_to_response(r) for r in rows], total, total_pages


def lookup_reputation(
    db: Session,
    organization_id: uuid.UUID,
    value: str,
) -> ReputationLookupResponse:
    norm = value.strip().lower()
    rows = list(
        db.scalars(
            select(ThreatIndicator).where(
                ThreatIndicator.organization_id == organization_id,
                ThreatIndicator.is_active.is_(True),
                or_(ThreatIndicator.value == norm, ThreatIndicator.value == value.strip()),
            )
        ).all()
    )
    responses = [_to_response(r) for r in rows]
    highest = max((r.confidence_score for r in responses), default=0)
    return ReputationLookupResponse(
        query=value,
        matched=len(responses) > 0,
        highest_confidence=highest,
        indicators=responses,
    )


def expire_stale_indicators(db: Session, organization_id: uuid.UUID) -> int:
    now = datetime.now(UTC)
    rows = db.scalars(
        select(ThreatIndicator).where(
            ThreatIndicator.organization_id == organization_id,
            ThreatIndicator.is_active.is_(True),
            ThreatIndicator.expires_at.is_not(None),
        )
    ).all()
    expired = 0
    for row in rows:
        exp = row.expires_at if row.expires_at.tzinfo else row.expires_at.replace(tzinfo=UTC)
        if exp <= now:
            row.is_active = False
            expired += 1
    db.commit()
    return expired


def export_org_stix(db: Session, organization_id: uuid.UUID) -> dict:
    rows = db.scalars(
        select(ThreatIndicator).where(
            ThreatIndicator.organization_id == organization_id,
            ThreatIndicator.is_active.is_(True),
        )
    ).all()
    serialized = [
        {
            "id": str(r.id),
            "stix_id": r.stix_id,
            "indicator_type": r.indicator_type,
            "value": r.value,
            "threat_type": r.threat_type,
            "confidence_score": r.confidence_score,
            "description": r.description,
            "tags": r.tags,
            "valid_from": r.valid_from.isoformat(),
        }
        for r in rows
    ]
    return export_stix_bundle(serialized)


def link_indicators(
    db: Session,
    organization_id: uuid.UUID,
    source_id: uuid.UUID,
    payload: IndicatorRelationshipCreate,
) -> dict[str, str]:
    _intel_repo.get_or_404(db, organization_id, source_id)
    _intel_repo.get_or_404(db, organization_id, payload.target_indicator_id)
    rel = IndicatorRelationship(
        organization_id=organization_id,
        source_indicator_id=source_id,
        target_indicator_id=payload.target_indicator_id,
        relationship_type=payload.relationship_type,
    )
    db.add(rel)
    db.commit()
    return {"id": str(rel.id), "relationship_type": rel.relationship_type}
