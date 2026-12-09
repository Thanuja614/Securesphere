"""Asset discovery, scope governance, software inventory, and dependency relationship services."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.core.exceptions import ConflictError, ScopeViolationError, ValidationError
from app.engines.asset_scope import (
    compute_asset_risk_score,
    enforce_authorized_scope,
    validate_cidr_list,
    validate_ip_address,
)
from app.models.assets import Asset, AssetRelationship, AuthorizationScope, SoftwareInventory
from app.models.iam import User
from app.repositories.base import TenantRepository
from app.schemas.assets import (
    AssetCreateRequest,
    AssetDiscoveryBatchRequest,
    AssetDiscoveryBatchResult,
    AssetRelationshipCreate,
    AssetRelationshipResponse,
    AssetResponse,
    AssetUpdateRequest,
    AuthorizationScopeCreate,
    AuthorizationScopeResponse,
    SoftwareItemCreate,
    SoftwareItemResponse,
)
from app.services.audit_service import record_audit_event

_asset_repo = TenantRepository(Asset, "Asset")


def _active_scope_rules(db: Session, organization_id: uuid.UUID) -> tuple[list[str], list[str], int]:
    scopes = list(
        db.scalars(
            select(AuthorizationScope).where(
                AuthorizationScope.organization_id == organization_id,
                AuthorizationScope.is_active.is_(True),
            )
        ).all()
    )
    cidrs: list[str] = []
    domains: list[str] = []
    max_rate = 25
    for sc in scopes:
        cidrs.extend(sc.cidr_ranges)
        domains.extend(sc.allowed_domains)
        max_rate = min(max_rate, sc.max_rate_per_sec)
    return cidrs, domains, max_rate


def create_authorization_scope(
    db: Session,
    organization_id: uuid.UUID,
    payload: AuthorizationScopeCreate,
    *,
    actor: User,
) -> AuthorizationScopeResponse:
    existing = db.scalar(
        select(AuthorizationScope).where(
            AuthorizationScope.organization_id == organization_id,
            AuthorizationScope.name == payload.name,
        )
    )
    if existing is not None:
        raise ConflictError("Authorization scope name already exists.")

    cidrs = validate_cidr_list(payload.cidr_ranges)
    domains = [d.strip().lower() for d in payload.allowed_domains if d.strip()]
    if not cidrs and not domains:
        raise ValidationError("At least one CIDR range or allowed domain must be specified.")

    scope = AuthorizationScope(
        organization_id=organization_id,
        name=payload.name,
        cidr_ranges=cidrs,
        allowed_domains=domains,
        max_rate_per_sec=payload.max_rate_per_sec,
        approved_by_email=actor.email,
        notes=payload.notes,
    )
    db.add(scope)
    db.flush()
    record_audit_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        action="assets.scope.created",
        resource_type="authorization_scope",
        resource_id=str(scope.id),
        details={"cidrs": cidrs, "domains": domains},
    )
    db.commit()
    db.refresh(scope)
    return AuthorizationScopeResponse.model_validate(scope, from_attributes=True)


def list_authorization_scopes(
    db: Session,
    organization_id: uuid.UUID,
) -> list[AuthorizationScopeResponse]:
    rows = db.scalars(
        select(AuthorizationScope)
        .where(AuthorizationScope.organization_id == organization_id)
        .order_by(AuthorizationScope.created_at.desc())
    ).all()
    return [AuthorizationScopeResponse.model_validate(r, from_attributes=True) for r in rows]


def register_asset(
    db: Session,
    organization_id: uuid.UUID,
    payload: AssetCreateRequest,
    *,
    actor: User,
    enforce_scope: bool = True,
) -> AssetResponse:
    validate_ip_address(payload.ip_address)
    if enforce_scope:
        cidrs, domains, _ = _active_scope_rules(db, organization_id)
        if not cidrs and not domains:
            raise ScopeViolationError(
                "No active authorization scope is configured for asset discovery.",
            )
        enforce_authorized_scope(
            ip_address=payload.ip_address,
            hostname=payload.hostname,
            cidr_ranges=cidrs,
            allowed_domains=domains,
        )

    existing = db.scalar(
        select(Asset).where(
            Asset.organization_id == organization_id,
            Asset.hostname == payload.hostname.lower(),
            Asset.is_deleted.is_(False),
        )
    )
    if existing is not None:
        raise ConflictError("Asset hostname already registered.", details={"hostname": payload.hostname})

    risk = compute_asset_risk_score(
        criticality_score=payload.criticality_score,
        exposure=payload.exposure,
        device_class=payload.device_class,
    )
    asset = Asset(
        organization_id=organization_id,
        hostname=payload.hostname.lower(),
        ip_address=payload.ip_address.strip(),
        mac_address=payload.mac_address,
        device_class=payload.device_class,
        environment=payload.environment,
        os_name=payload.os_name,
        os_version=payload.os_version,
        owner_email=payload.owner_email,
        business_unit=payload.business_unit,
        criticality_score=payload.criticality_score,
        risk_score=risk,
        exposure=payload.exposure,
        tags=payload.tags,
        last_seen_at=datetime.now(UTC),
    )
    db.add(asset)
    db.flush()
    record_audit_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        action="assets.registered",
        resource_type="asset",
        resource_id=str(asset.id),
        details={"hostname": asset.hostname, "ip_address": asset.ip_address},
    )
    db.commit()
    db.refresh(asset)
    return AssetResponse.model_validate(asset, from_attributes=True)


def run_authorized_discovery_batch(
    db: Session,
    organization_id: uuid.UUID,
    payload: AssetDiscoveryBatchRequest,
    *,
    actor: User,
) -> AssetDiscoveryBatchResult:
    cidrs, domains, max_rate = _active_scope_rules(db, organization_id)
    if payload.enforce_scope and not cidrs and not domains:
        raise ScopeViolationError("Configure at least one active authorization scope before discovery.")
    if len(payload.candidates) > max_rate * 2:
        raise ValidationError(
            "Batch exceeds configured scope rate-limit ceiling.",
            details={"max_batch_size": max_rate * 2},
        )

    enrolled: list[AssetResponse] = []
    rejected: list[dict[str, str]] = []
    for candidate in payload.candidates:
        try:
            created = register_asset(
                db,
                organization_id,
                candidate,
                actor=actor,
                enforce_scope=payload.enforce_scope,
            )
            enrolled.append(created)
        except (ScopeViolationError, ConflictError, ValidationError) as exc:
            rejected.append({"hostname": candidate.hostname, "reason": exc.message})

    return AssetDiscoveryBatchResult(enrolled=enrolled, rejected=rejected)


def list_assets(
    db: Session,
    organization_id: uuid.UUID,
    *,
    search: str | None = None,
    device_class: str | None = None,
    lifecycle_state: str | None = None,
    page: int = 1,
    page_size: int = 25,
) -> tuple[list[AssetResponse], int, int]:
    filters = []
    if search:
        pattern = f"%{search.strip().lower()}%"
        filters.append(or_(Asset.hostname.ilike(pattern), Asset.ip_address.ilike(pattern)))
    if device_class:
        filters.append(Asset.device_class == device_class)
    if lifecycle_state:
        filters.append(Asset.lifecycle_state == lifecycle_state)

    rows, total, total_pages = _asset_repo.list_paginated(
        db,
        organization_id,
        page=page,
        page_size=page_size,
        extra_filters=filters,
        order_by=Asset.risk_score.desc(),
    )
    return [AssetResponse.model_validate(r, from_attributes=True) for r in rows], total, total_pages


def get_asset(db: Session, organization_id: uuid.UUID, asset_id: uuid.UUID) -> AssetResponse:
    asset = _asset_repo.get_or_404(db, organization_id, asset_id)
    return AssetResponse.model_validate(asset, from_attributes=True)


def update_asset(
    db: Session,
    organization_id: uuid.UUID,
    asset_id: uuid.UUID,
    payload: AssetUpdateRequest,
    *,
    actor: User,
) -> AssetResponse:
    asset = _asset_repo.get_or_404(db, organization_id, asset_id)
    if payload.ip_address is not None:
        validate_ip_address(payload.ip_address)
        asset.ip_address = payload.ip_address.strip()
    for field, value in payload.model_dump(exclude_none=True, exclude={"ip_address"}).items():
        setattr(asset, field, value)

    sw_count = len(asset.software_items)
    asset.risk_score = compute_asset_risk_score(
        criticality_score=asset.criticality_score,
        exposure=asset.exposure,
        device_class=asset.device_class,
        software_count=sw_count,
    )
    record_audit_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        action="assets.updated",
        resource_type="asset",
        resource_id=str(asset.id),
    )
    db.commit()
    db.refresh(asset)
    return AssetResponse.model_validate(asset, from_attributes=True)


def add_software_item(
    db: Session,
    organization_id: uuid.UUID,
    asset_id: uuid.UUID,
    payload: SoftwareItemCreate,
) -> SoftwareItemResponse:
    asset = _asset_repo.get_or_404(db, organization_id, asset_id)
    item = SoftwareInventory(
        organization_id=organization_id,
        asset_id=asset.id,
        vendor=payload.vendor,
        product=payload.product,
        version=payload.version,
        cpe_uri=payload.cpe_uri,
        install_path=payload.install_path,
    )
    db.add(item)
    db.flush()
    asset.risk_score = compute_asset_risk_score(
        criticality_score=asset.criticality_score,
        exposure=asset.exposure,
        device_class=asset.device_class,
        software_count=len(asset.software_items),
    )
    db.commit()
    db.refresh(item)
    return SoftwareItemResponse.model_validate(item, from_attributes=True)


def list_asset_software(
    db: Session,
    organization_id: uuid.UUID,
    asset_id: uuid.UUID,
) -> list[SoftwareItemResponse]:
    _asset_repo.get_or_404(db, organization_id, asset_id)
    rows = db.scalars(
        select(SoftwareInventory).where(
            SoftwareInventory.organization_id == organization_id,
            SoftwareInventory.asset_id == asset_id,
        )
    ).all()
    return [SoftwareItemResponse.model_validate(r, from_attributes=True) for r in rows]


def add_asset_relationship(
    db: Session,
    organization_id: uuid.UUID,
    source_asset_id: uuid.UUID,
    payload: AssetRelationshipCreate,
) -> AssetRelationshipResponse:
    if source_asset_id == payload.target_asset_id:
        raise ValidationError("Asset cannot relate to itself.")
    _asset_repo.get_or_404(db, organization_id, source_asset_id)
    _asset_repo.get_or_404(db, organization_id, payload.target_asset_id)

    rel = AssetRelationship(
        organization_id=organization_id,
        source_asset_id=source_asset_id,
        target_asset_id=payload.target_asset_id,
        relationship_type=payload.relationship_type,
        protocol_port=payload.protocol_port,
    )
    db.add(rel)
    db.commit()
    db.refresh(rel)
    return AssetRelationshipResponse.model_validate(rel, from_attributes=True)


def list_asset_relationships(
    db: Session,
    organization_id: uuid.UUID,
    asset_id: uuid.UUID,
) -> list[AssetRelationshipResponse]:
    _asset_repo.get_or_404(db, organization_id, asset_id)
    rows = db.scalars(
        select(AssetRelationship).where(
            AssetRelationship.organization_id == organization_id,
            or_(
                AssetRelationship.source_asset_id == asset_id,
                AssetRelationship.target_asset_id == asset_id,
            ),
        )
    ).all()
    return [AssetRelationshipResponse.model_validate(r, from_attributes=True) for r in rows]
