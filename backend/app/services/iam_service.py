"""IAM, RBAC, Session, Password Policy, and Access Review service logic."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime

from sqlalchemy import delete, or_, select
from sqlalchemy.orm import Session

from app.core.exceptions import ConflictError, NotFoundError, ValidationError
from app.core.security import hash_password, revoke_jti, validate_password_complexity
from app.db.redis_client import RedisClientAdapter
from app.models.iam import AuditLog, Permission, Role, RolePermission, User, UserRole, UserSession
from app.models.organization import PasswordPolicy
from app.repositories.base import TenantRepository, paginate_query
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
from app.services.audit_service import record_audit_event
from app.services.auth_service import get_user_roles_and_permissions

_user_repo = TenantRepository(User, "User")


def _get_org_policy(db: Session, organization_id: uuid.UUID) -> PasswordPolicy:
    policy = db.scalar(select(PasswordPolicy).where(PasswordPolicy.organization_id == organization_id))
    if policy is None:
        policy = PasswordPolicy(organization_id=organization_id)
        db.add(policy)
        db.flush()
    return policy


def _resolve_roles(db: Session, organization_id: uuid.UUID, role_names: list[str]) -> list[Role]:
    if not role_names:
        return []
    roles = list(
        db.scalars(
            select(Role).where(
                or_(Role.organization_id == organization_id, Role.organization_id.is_(None)),
                Role.name.in_(role_names),
            )
        ).all()
    )
    found = {r.name for r in roles}
    missing = [name for name in role_names if name not in found]
    if missing:
        raise ValidationError("One or more roles do not exist.", details={"missing_roles": missing})
    return roles


def _to_user_summary(db: Session, user: User) -> UserSummaryResponse:
    roles, _ = get_user_roles_and_permissions(db, user.id)
    return UserSummaryResponse(
        id=user.id,
        organization_id=user.organization_id,
        email=user.email,
        full_name=user.full_name,
        status=user.status,
        is_privileged=user.is_privileged,
        mfa_enabled=user.mfa_enabled,
        roles=roles,
        last_login_at=user.last_login_at,
        last_login_ip=user.last_login_ip,
        created_at=user.created_at,
    )


def list_users(
    db: Session,
    organization_id: uuid.UUID,
    *,
    search: str | None = None,
    status_filter: str | None = None,
    page: int = 1,
    page_size: int = 25,
) -> tuple[list[UserSummaryResponse], int, int]:
    filters = []
    if search:
        pattern = f"%{search.strip().lower()}%"
        filters.append(or_(User.email.ilike(pattern), User.full_name.ilike(pattern)))
    if status_filter:
        filters.append(User.status == status_filter)
    rows, total, total_pages = _user_repo.list_paginated(
        db,
        organization_id,
        page=page,
        page_size=page_size,
        extra_filters=filters,
    )
    return [_to_user_summary(db, u) for u in rows], total, total_pages


def create_user(
    db: Session,
    organization_id: uuid.UUID,
    payload: UserCreateRequest,
    *,
    actor: User,
) -> UserSummaryResponse:
    email_norm = payload.email.lower()
    existing = db.scalar(
        select(User).where(User.organization_id == organization_id, User.email == email_norm)
    )
    if existing is not None:
        raise ConflictError("User email already exists in this organization.", details={"email": email_norm})

    policy = _get_org_policy(db, organization_id)
    validate_password_complexity(
        payload.password,
        min_length=policy.min_length,
        require_uppercase=policy.require_uppercase,
        require_lowercase=policy.require_lowercase,
        require_digit=policy.require_digit,
        require_symbol=policy.require_symbol,
    )
    roles = _resolve_roles(db, organization_id, payload.role_names)

    user = User(
        organization_id=organization_id,
        email=email_norm,
        full_name=payload.full_name,
        password_hash=hash_password(payload.password),
        is_privileged=payload.is_privileged,
        password_changed_at=datetime.now(UTC),
    )
    db.add(user)
    db.flush()
    for role in roles:
        db.add(UserRole(user_id=user.id, role_id=role.id))

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        action="iam.user.created",
        resource_type="user",
        resource_id=str(user.id),
        details={"email": user.email, "roles": [r.name for r in roles]},
    )
    db.commit()
    db.refresh(user)
    return _to_user_summary(db, user)


def update_user(
    db: Session,
    organization_id: uuid.UUID,
    user_id: uuid.UUID,
    payload: UserUpdateRequest,
    *,
    actor: User,
) -> UserSummaryResponse:
    user = _user_repo.get_or_404(db, organization_id, user_id)
    if payload.full_name is not None:
        user.full_name = payload.full_name
    if payload.status is not None:
        user.status = payload.status
    if payload.is_privileged is not None:
        user.is_privileged = payload.is_privileged
    if payload.role_names is not None:
        roles = _resolve_roles(db, organization_id, payload.role_names)
        db.execute(delete(UserRole).where(UserRole.user_id == user.id))
        for role in roles:
            db.add(UserRole(user_id=user.id, role_id=role.id))

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        action="iam.user.updated",
        resource_type="user",
        resource_id=str(user.id),
        details=payload.model_dump(exclude_none=True),
    )
    db.commit()
    db.refresh(user)
    return _to_user_summary(db, user)


def list_permissions(db: Session) -> list[PermissionResponse]:
    rows = db.scalars(select(Permission).order_by(Permission.module, Permission.code)).all()
    return [
        PermissionResponse(id=p.id, code=p.code, module=p.module, description=p.description)
        for p in rows
    ]


def _role_to_response(db: Session, role: Role) -> RoleResponse:
    codes = list(
        db.scalars(
            select(Permission.code)
            .join(RolePermission, RolePermission.permission_id == Permission.id)
            .where(RolePermission.role_id == role.id)
        ).all()
    )
    return RoleResponse(
        id=role.id,
        name=role.name,
        description=role.description,
        is_system=role.is_system,
        permissions=sorted(codes),
    )


def list_roles(db: Session, organization_id: uuid.UUID) -> list[RoleResponse]:
    roles = db.scalars(
        select(Role)
        .where(or_(Role.organization_id == organization_id, Role.organization_id.is_(None)))
        .order_by(Role.name)
    ).all()
    return [_role_to_response(db, r) for r in roles]


def _resolve_permissions(db: Session, codes: list[str]) -> list[Permission]:
    perms = list(db.scalars(select(Permission).where(Permission.code.in_(codes))).all())
    found = {p.code for p in perms}
    missing = [c for c in codes if c not in found]
    if missing:
        raise ValidationError("Unknown permission codes.", details={"missing_permissions": missing})
    return perms


def create_role(
    db: Session,
    organization_id: uuid.UUID,
    payload: RoleCreateRequest,
    *,
    actor: User,
) -> RoleResponse:
    existing = db.scalar(
        select(Role).where(Role.organization_id == organization_id, Role.name == payload.name)
    )
    if existing is not None:
        raise ConflictError("Role name already exists.", details={"name": payload.name})

    perms = _resolve_permissions(db, payload.permission_codes)

    role = Role(organization_id=organization_id, name=payload.name, description=payload.description)
    db.add(role)
    db.flush()
    for perm in perms:
        db.add(RolePermission(role_id=role.id, permission_id=perm.id))

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        action="iam.role.created",
        resource_type="role",
        resource_id=str(role.id),
        details={"name": role.name, "permissions": sorted(p.code for p in perms)},
    )
    db.commit()
    db.refresh(role)
    return _role_to_response(db, role)


def update_role(
    db: Session,
    organization_id: uuid.UUID,
    role_id: uuid.UUID,
    payload: RoleUpdateRequest,
    *,
    actor: User,
) -> RoleResponse:
    role = db.scalar(select(Role).where(Role.id == role_id, Role.organization_id == organization_id))
    if role is None:
        raise NotFoundError("Role not found.", details={"id": str(role_id)})
    if payload.description is not None:
        role.description = payload.description
    if payload.permission_codes is not None:
        perms = _resolve_permissions(db, payload.permission_codes)
        db.execute(delete(RolePermission).where(RolePermission.role_id == role.id))
        for perm in perms:
            db.add(RolePermission(role_id=role.id, permission_id=perm.id))

    record_audit_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        action="iam.role.updated",
        resource_type="role",
        resource_id=str(role.id),
    )
    db.commit()
    return _role_to_response(db, role)


def get_password_policy(db: Session, organization_id: uuid.UUID) -> PasswordPolicyResponse:
    policy = _get_org_policy(db, organization_id)
    return PasswordPolicyResponse.model_validate(policy, from_attributes=True)


def update_password_policy(
    db: Session,
    organization_id: uuid.UUID,
    payload: PasswordPolicyUpdateRequest,
    *,
    actor: User,
) -> PasswordPolicyResponse:
    policy = _get_org_policy(db, organization_id)
    for field, value in payload.model_dump(exclude_none=True).items():
        setattr(policy, field, value)
    record_audit_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        action="iam.password_policy.updated",
        resource_type="password_policy",
        resource_id=str(policy.id),
        details=payload.model_dump(exclude_none=True),
    )
    db.commit()
    db.refresh(policy)
    return PasswordPolicyResponse.model_validate(policy, from_attributes=True)


def list_sessions(
    db: Session,
    organization_id: uuid.UUID,
    *,
    user_id: uuid.UUID | None = None,
) -> list[UserSessionResponse]:
    stmt = select(UserSession).where(UserSession.organization_id == organization_id)
    if user_id is not None:
        stmt = stmt.where(UserSession.user_id == user_id)
    rows = db.scalars(stmt.order_by(UserSession.created_at.desc())).all()
    return [UserSessionResponse.model_validate(s, from_attributes=True) for s in rows]


def revoke_user_session(
    db: Session,
    cache: RedisClientAdapter,
    organization_id: uuid.UUID,
    session_id: uuid.UUID,
    *,
    actor: User,
) -> None:
    session_row = db.scalar(
        select(UserSession).where(
            UserSession.id == session_id,
            UserSession.organization_id == organization_id,
        )
    )
    if session_row is None:
        raise NotFoundError("Session not found.", details={"id": str(session_id)})
    session_row.revoked_at = datetime.now(UTC)
    revoke_jti(cache, session_row.refresh_jti)
    record_audit_event(
        db,
        organization_id=organization_id,
        actor_user_id=actor.id,
        actor_email=actor.email,
        action="iam.session.revoked",
        resource_type="session",
        resource_id=str(session_row.id),
    )
    db.commit()


def list_audit_logs(
    db: Session,
    organization_id: uuid.UUID,
    *,
    action: str | None = None,
    resource_type: str | None = None,
    page: int = 1,
    page_size: int = 50,
) -> tuple[list[AuditLogResponse], int, int]:
    stmt = select(AuditLog).where(AuditLog.organization_id == organization_id)
    if action:
        stmt = stmt.where(AuditLog.action.ilike(f"%{action}%"))
    if resource_type:
        stmt = stmt.where(AuditLog.resource_type == resource_type)
    stmt = stmt.order_by(AuditLog.created_at.desc())
    rows, total, total_pages = paginate_query(db, stmt, page=page, page_size=page_size)
    return [AuditLogResponse.model_validate(r, from_attributes=True) for r in rows], total, total_pages


def generate_access_review(db: Session, organization_id: uuid.UUID) -> AccessReviewReportResponse:
    users = list(db.scalars(select(User).where(User.organization_id == organization_id)).all())
    total = len(users)
    active = [u for u in users if u.status == "active"]
    privileged = [u for u in active if u.is_privileged]
    priv_no_mfa = [u for u in privileged if not u.mfa_enabled]
    mfa_enabled_active = sum(1 for u in active if u.mfa_enabled)
    mfa_pct = round((mfa_enabled_active / len(active)) * 100.0, 2) if active else 0.0

    findings: list[dict] = []
    for u in priv_no_mfa:
        findings.append(
            {
                "severity": "high",
                "finding_type": "privileged_account_without_mfa",
                "user_id": str(u.id),
                "email": u.email,
                "recommendation": "Enforce TOTP MFA enrollment for this privileged account.",
            }
        )

    return AccessReviewReportResponse(
        organization_id=organization_id,
        total_users=total,
        active_users=len(active),
        privileged_users=len(privileged),
        privileged_without_mfa=len(priv_no_mfa),
        mfa_adoption_percent=mfa_pct,
        inactive_or_suspended_users=total - len(active),
        findings=findings,
    )
