"""Identity, RBAC, Session, Password Policy, Access Review, and Audit Log API routes."""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, Query, status
from sqlalchemy.orm import Session

from app.api.v1.deps import CurrentPrincipal, get_cache, require_permission
from app.db.redis_client import RedisClientAdapter
from app.db.session import get_db
from app.schemas.common import MessageResponse, PaginatedResponse
from app.schemas.iam import (
    AccessReviewReportResponse,
    AuditLogResponse,
    PasswordPolicyResponse,
    PasswordPolicyUpdateRequest,
    PermissionResponse,
    RoleCreateRequest,
    RoleResponse,
    RoleUpdateRequest,
    UserCreateRequest,
    UserSessionResponse,
    UserSummaryResponse,
    UserUpdateRequest,
)
from app.services import iam_service

router = APIRouter(prefix="/iam", tags=["Identity & Access Security"])


@router.get("/users", response_model=PaginatedResponse[UserSummaryResponse])
def list_users(
    search: str | None = None,
    status_filter: str | None = Query(default=None, alias="status"),
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=25, ge=1, le=200),
    principal: CurrentPrincipal = Depends(require_permission("users:read")),
    db: Session = Depends(get_db),
) -> PaginatedResponse[UserSummaryResponse]:
    items, total, total_pages = iam_service.list_users(
        db,
        principal.organization_id,
        search=search,
        status_filter=status_filter,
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


@router.post("/users", response_model=UserSummaryResponse, status_code=status.HTTP_201_CREATED)
def create_user(
    payload: UserCreateRequest,
    principal: CurrentPrincipal = Depends(require_permission("users:write")),
    db: Session = Depends(get_db),
) -> UserSummaryResponse:
    return iam_service.create_user(db, principal.organization_id, payload, actor=principal.user)


@router.patch("/users/{user_id}", response_model=UserSummaryResponse)
def update_user(
    user_id: uuid.UUID,
    payload: UserUpdateRequest,
    principal: CurrentPrincipal = Depends(require_permission("users:write")),
    db: Session = Depends(get_db),
) -> UserSummaryResponse:
    return iam_service.update_user(
        db,
        principal.organization_id,
        user_id,
        payload,
        actor=principal.user,
    )


@router.get("/permissions", response_model=list[PermissionResponse])
def list_permissions(
    _principal: CurrentPrincipal = Depends(require_permission("users:read")),
    db: Session = Depends(get_db),
) -> list[PermissionResponse]:
    return iam_service.list_permissions(db)


@router.get("/roles", response_model=list[RoleResponse])
def list_roles(
    principal: CurrentPrincipal = Depends(require_permission("users:read")),
    db: Session = Depends(get_db),
) -> list[RoleResponse]:
    return iam_service.list_roles(db, principal.organization_id)


@router.post("/roles", response_model=RoleResponse, status_code=status.HTTP_201_CREATED)
def create_role(
    payload: RoleCreateRequest,
    principal: CurrentPrincipal = Depends(require_permission("roles:manage")),
    db: Session = Depends(get_db),
) -> RoleResponse:
    return iam_service.create_role(db, principal.organization_id, payload, actor=principal.user)


@router.patch("/roles/{role_id}", response_model=RoleResponse)
def update_role(
    role_id: uuid.UUID,
    payload: RoleUpdateRequest,
    principal: CurrentPrincipal = Depends(require_permission("roles:manage")),
    db: Session = Depends(get_db),
) -> RoleResponse:
    return iam_service.update_role(
        db,
        principal.organization_id,
        role_id,
        payload,
        actor=principal.user,
    )


@router.get("/password-policy", response_model=PasswordPolicyResponse)
def get_password_policy(
    principal: CurrentPrincipal = Depends(require_permission("users:read")),
    db: Session = Depends(get_db),
) -> PasswordPolicyResponse:
    return iam_service.get_password_policy(db, principal.organization_id)


@router.patch("/password-policy", response_model=PasswordPolicyResponse)
def update_password_policy(
    payload: PasswordPolicyUpdateRequest,
    principal: CurrentPrincipal = Depends(require_permission("org:manage")),
    db: Session = Depends(get_db),
) -> PasswordPolicyResponse:
    return iam_service.update_password_policy(
        db,
        principal.organization_id,
        payload,
        actor=principal.user,
    )


@router.get("/sessions", response_model=list[UserSessionResponse])
def list_sessions(
    user_id: uuid.UUID | None = None,
    principal: CurrentPrincipal = Depends(require_permission("users:read")),
    db: Session = Depends(get_db),
) -> list[UserSessionResponse]:
    return iam_service.list_sessions(db, principal.organization_id, user_id=user_id)


@router.delete("/sessions/{session_id}", response_model=MessageResponse)
def revoke_session(
    session_id: uuid.UUID,
    principal: CurrentPrincipal = Depends(require_permission("users:write")),
    db: Session = Depends(get_db),
    cache: RedisClientAdapter = Depends(get_cache),
) -> MessageResponse:
    iam_service.revoke_user_session(db, cache, principal.organization_id, session_id, actor=principal.user)
    return MessageResponse(message="Session revoked successfully.")


@router.get("/audit-logs", response_model=PaginatedResponse[AuditLogResponse])
def list_audit_logs(
    action: str | None = None,
    resource_type: str | None = None,
    page: int = Query(default=1, ge=1),
    page_size: int = Query(default=50, ge=1, le=200),
    principal: CurrentPrincipal = Depends(require_permission("audit:read")),
    db: Session = Depends(get_db),
) -> PaginatedResponse[AuditLogResponse]:
    items, total, total_pages = iam_service.list_audit_logs(
        db,
        principal.organization_id,
        action=action,
        resource_type=resource_type,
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


@router.get("/access-review", response_model=AccessReviewReportResponse)
def get_access_review(
    principal: CurrentPrincipal = Depends(require_permission("users:read")),
    db: Session = Depends(get_db),
) -> AccessReviewReportResponse:
    return iam_service.generate_access_review(db, principal.organization_id)
