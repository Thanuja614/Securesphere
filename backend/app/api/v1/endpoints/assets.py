"""Asset Discovery, Inventory, Software, and Dependency Relationship API routes."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.api.v1.deps import CurrentPrincipal, require_permission
from app.db.session import get_db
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
from app.schemas.common import PaginatedResponse
from app.services import asset_service

router = APIRouter(prefix="/assets", tags=["Asset Discovery & Management"])


@router.get("/scopes", response_model=list[AuthorizationScopeResponse])
def list_scopes(
    principal: CurrentPrincipal = Depends(require_permission("assets:read")),
    db: Session = Depends(get_db),
) -> list[AuthorizationScopeResponse]:
    return asset_service.list_authorization_scopes(db, principal.organization_id)


@router.post("/scopes", response_model=AuthorizationScopeResponse, status_code=status.HTTP_201_CREATED)
def create_scope(
    payload: AuthorizationScopeCreate,
    principal: CurrentPrincipal = Depends(require_permission("assets:write")),
    db: Session = Depends(get_db),
) -> AuthorizationScopeResponse:
    return asset_service.create_authorization_scope(
        db,
        principal.organization_id,
        payload,
        actor=principal.user,
    )


@router.post("/discovery", response_model=AssetDiscoveryBatchResult)
def run_discovery(
    payload: AssetDiscoveryBatchRequest,
    principal: CurrentPrincipal = Depends(require_permission("assets:write")),
    db: Session = Depends(get_db),
) -> AssetDiscoveryBatchResult:
    return asset_service.run_authorized_discovery_batch(
        db,
        principal.organization_id,
        payload,
        actor=principal.user,
    )


@router.get("", response_model=PaginatedResponse[AssetResponse])
def list_assets(
    search: str | None = None,
    device_class: str | None = None,
    lifecycle_state: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    principal: CurrentPrincipal = Depends(require_permission("assets:read")),
    db: Session = Depends(get_db),
) -> PaginatedResponse[AssetResponse]:
    items, total, total_pages = asset_service.list_assets(
        db,
        principal.organization_id,
        search=search,
        device_class=device_class,
        lifecycle_state=lifecycle_state,
        page=page,
        page_size=page_size,
    )
    return PaginatedResponse(
        items=items,
        total=total,
        page=page,
        page_size=page_size,
        total_pages=total_pages,
    )


@router.post("", response_model=AssetResponse, status_code=status.HTTP_201_CREATED)
def create_asset(
    payload: AssetCreateRequest,
    enforce_scope: bool = True,
    principal: CurrentPrincipal = Depends(require_permission("assets:write")),
    db: Session = Depends(get_db),
) -> AssetResponse:
    return asset_service.register_asset(
        db,
        principal.organization_id,
        payload,
        actor=principal.user,
        enforce_scope=enforce_scope,
    )


@router.get("/{asset_id}", response_model=AssetResponse)
def get_asset(
    asset_id: uuid.UUID,
    principal: CurrentPrincipal = Depends(require_permission("assets:read")),
    db: Session = Depends(get_db),
) -> AssetResponse:
    return asset_service.get_asset(db, principal.organization_id, asset_id)


@router.patch("/{asset_id}", response_model=AssetResponse)
def update_asset(
    asset_id: uuid.UUID,
    payload: AssetUpdateRequest,
    principal: CurrentPrincipal = Depends(require_permission("assets:write")),
    db: Session = Depends(get_db),
) -> AssetResponse:
    return asset_service.update_asset(
        db,
        principal.organization_id,
        asset_id,
        payload,
        actor=principal.user,
    )


@router.get("/{asset_id}/software", response_model=list[SoftwareItemResponse])
def list_software(
    asset_id: uuid.UUID,
    principal: CurrentPrincipal = Depends(require_permission("assets:read")),
    db: Session = Depends(get_db),
) -> list[SoftwareItemResponse]:
    return asset_service.list_asset_software(db, principal.organization_id, asset_id)


@router.post("/{asset_id}/software", response_model=SoftwareItemResponse, status_code=status.HTTP_201_CREATED)
def add_software(
    asset_id: uuid.UUID,
    payload: SoftwareItemCreate,
    principal: CurrentPrincipal = Depends(require_permission("assets:write")),
    db: Session = Depends(get_db),
) -> SoftwareItemResponse:
    return asset_service.add_software_item(db, principal.organization_id, asset_id, payload)


@router.get("/{asset_id}/relationships", response_model=list[AssetRelationshipResponse])
def list_relationships(
    asset_id: uuid.UUID,
    principal: CurrentPrincipal = Depends(require_permission("assets:read")),
    db: Session = Depends(get_db),
) -> list[AssetRelationshipResponse]:
    return asset_service.list_asset_relationships(db, principal.organization_id, asset_id)


@router.post(
    "/{asset_id}/relationships",
    response_model=AssetRelationshipResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_relationship(
    asset_id: uuid.UUID,
    payload: AssetRelationshipCreate,
    principal: CurrentPrincipal = Depends(require_permission("assets:write")),
    db: Session = Depends(get_db),
) -> AssetRelationshipResponse:
    return asset_service.add_asset_relationship(db, principal.organization_id, asset_id, payload)
