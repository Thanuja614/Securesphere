"""Authentication, bootstrap registration, lockout, and token rotation service."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta

import pyotp
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.exceptions import AuthenticationError, ConflictError
from app.core.security import (
    create_token,
    decode_token,
    hash_password,
    is_jti_revoked,
    revoke_jti,
    validate_password_complexity,
    verify_password,
)
from app.db.redis_client import RedisClientAdapter
from app.models.iam import MFABackupCode, Permission, Role, RolePermission, User, UserRole, UserSession
from app.models.organization import Organization, PasswordPolicy
from app.schemas.auth import (
    AuthenticatedUserResponse,
    BootstrapOrganizationRequest,
    LoginRequest,
    TokenPairResponse,
)
from app.services.audit_service import record_audit_event

DEFAULT_PERMISSIONS = [
    ("org:manage", "iam", "Manage organization settings and policies"),
    ("users:read", "iam", "View organization users and roles"),
    ("users:write", "iam", "Create, update, and deactivate users"),
    ("roles:manage", "iam", "Create and modify RBAC roles and permissions"),
    ("audit:read", "iam", "View security audit logs"),
    ("assets:read", "assets", "View asset inventory"),
    ("assets:write", "assets", "Manage assets and authorized scan scopes"),
    ("vulnerabilities:read", "vulnerabilities", "View CVEs and patch status"),
    ("vulnerabilities:write", "vulnerabilities", "Manage vulnerability triage and remediation"),
    ("logs:read", "logs", "Search and view security logs"),
    ("logs:ingest", "logs", "Ingest security logs and manage log sources"),
    ("alerts:read", "detection", "View security alerts and detection rules"),
    ("alerts:write", "detection", "Triage alerts and manage detection rules"),
    ("incidents:read", "incidents", "View security incidents"),
    ("incidents:write", "incidents", "Create, update, and escalate incidents"),
    ("intel:read", "intel", "View threat intelligence indicators"),
    ("intel:write", "intel", "Import and curate threat intelligence"),
    ("compliance:read", "compliance", "View compliance controls and evidence"),
    ("compliance:write", "compliance", "Manage compliance controls and reports"),
    ("playbooks:execute", "automation", "Trigger or approve security playbooks"),
]


def _ensure_default_permissions(db: Session) -> list[Permission]:
    existing = {p.code: p for p in db.scalars(select(Permission)).all()}
    result: list[Permission] = []
    for code, module, description in DEFAULT_PERMISSIONS:
        perm = existing.get(code)
        if perm is None:
            perm = Permission(code=code, module=module, description=description)
            db.add(perm)
            db.flush()
        result.append(perm)
    return result


def get_user_roles_and_permissions(db: Session, user_id: uuid.UUID) -> tuple[list[str], list[str]]:
    """Return sorted role names and effective permission codes for a user."""
    roles_stmt = (
        select(Role)
        .join(UserRole, UserRole.role_id == Role.id)
        .where(UserRole.user_id == user_id)
    )
    roles = list(db.scalars(roles_stmt).all())
    role_names = sorted({r.name for r in roles})
    if not roles:
        return [], []
    role_ids = [r.id for r in roles]
    perms_stmt = (
        select(Permission.code)
        .join(RolePermission, RolePermission.permission_id == Permission.id)
        .where(RolePermission.role_id.in_(role_ids))
    )
    perm_codes = sorted(set(db.scalars(perms_stmt).all()))
    return role_names, perm_codes


def bootstrap_organization_and_admin(
    db: Session,
    payload: BootstrapOrganizationRequest,
    *,
    source_ip: str | None = None,
) -> tuple[Organization, User]:
    """Create a tenant organization, default password policy, admin role, and initial admin."""
    existing_org = db.scalar(select(Organization).where(Organization.slug == payload.organization_slug))
    if existing_org is not None:
        raise ConflictError(
            "Organization slug is already registered.",
            details={"organization_slug": payload.organization_slug},
        )

    validate_password_complexity(payload.password)

    org = Organization(
        name=payload.organization_name,
        slug=payload.organization_slug,
    )
    db.add(org)
    db.flush()

    policy = PasswordPolicy(organization_id=org.id)
    db.add(policy)

    permissions = _ensure_default_permissions(db)
    admin_role = Role(
        organization_id=org.id,
        name="org_admin",
        description="Organization Security Administrator",
        is_system=True,
    )
    analyst_role = Role(
        organization_id=org.id,
        name="soc_analyst",
        description="SOC Tier 1/2 Security Analyst",
        is_system=True,
    )
    db.add_all([admin_role, analyst_role])
    db.flush()

    for perm in permissions:
        db.add(RolePermission(role_id=admin_role.id, permission_id=perm.id))
        if perm.code.endswith(":read") or perm.code in {"alerts:write", "incidents:write"}:
            db.add(RolePermission(role_id=analyst_role.id, permission_id=perm.id))

    user = User(
        organization_id=org.id,
        email=payload.admin_email.lower(),
        full_name=payload.admin_full_name,
        password_hash=hash_password(payload.password),
        is_privileged=True,
        password_changed_at=datetime.now(UTC),
    )
    db.add(user)
    db.flush()

    db.add(UserRole(user_id=user.id, role_id=admin_role.id))
    record_audit_event(
        db,
        organization_id=org.id,
        actor_user_id=user.id,
        actor_email=user.email,
        action="organization.bootstrapped",
        resource_type="organization",
        resource_id=str(org.id),
        source_ip=source_ip,
        details={"slug": org.slug},
    )
    db.commit()
    db.refresh(org)
    db.refresh(user)
    return org, user


def _issue_session_tokens(
    db: Session,
    *,
    user: User,
    settings: Settings,
    ip_address: str,
    user_agent: str,
) -> TokenPairResponse:
    roles, permissions = get_user_roles_and_permissions(db, user.id)
    access_token, _, _ = create_token(
        subject=str(user.id),
        organization_id=str(user.organization_id),
        token_type="access",  # noqa: S106
        settings=settings,
        expires_delta=timedelta(minutes=settings.access_token_expire_minutes),
        extra_claims={"email": user.email, "roles": roles, "perms": permissions},
    )
    refresh_token, refresh_jti, refresh_exp = create_token(
        subject=str(user.id),
        organization_id=str(user.organization_id),
        token_type="refresh",  # noqa: S106
        settings=settings,
        expires_delta=timedelta(days=settings.refresh_token_expire_days),
    )
    db.add(
        UserSession(
            organization_id=user.organization_id,
            user_id=user.id,
            refresh_jti=refresh_jti,
            ip_address=ip_address,
            user_agent=user_agent[:255],
            expires_at=refresh_exp,
        )
    )
    return TokenPairResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        expires_in=settings.access_token_expire_minutes * 60,
    )


def _verify_mfa_or_backup(db: Session, user: User, code: str | None) -> bool:
    if not code:
        return False
    normalized = code.strip()
    if user.mfa_secret and pyotp.TOTP(user.mfa_secret).verify(normalized, valid_window=1):
        return True
    unused_codes = db.scalars(
        select(MFABackupCode).where(
            MFABackupCode.user_id == user.id,
            MFABackupCode.used_at.is_(None),
        )
    ).all()
    for backup in unused_codes:
        if verify_password(normalized, backup.code_hash):
            backup.used_at = datetime.now(UTC)
            return True
    return False


def authenticate_user(
    db: Session,
    cache: RedisClientAdapter,
    settings: Settings,
    payload: LoginRequest,
    *,
    ip_address: str = "unknown",
    user_agent: str = "unknown",
) -> TokenPairResponse:
    """Authenticate credentials, enforce lockout & MFA, persist session, and log audit event."""
    org = db.scalar(select(Organization).where(Organization.slug == payload.organization_slug))
    if org is None or not org.is_active:
        raise AuthenticationError("Invalid organization or credentials.")

    user = db.scalar(
        select(User).where(
            User.organization_id == org.id,
            User.email == payload.email.lower(),
        )
    )
    if user is None or user.status != "active":
        record_audit_event(
            db,
            organization_id=org.id,
            actor_email=payload.email.lower(),
            action="auth.login.failed",
            resource_type="session",
            outcome="failure",
            source_ip=ip_address,
            details={"reason": "unknown_or_inactive_user"},
        )
        db.commit()
        raise AuthenticationError("Invalid organization or credentials.")

    now = datetime.now(UTC)
    if user.locked_until is not None:
        locked_until = (
            user.locked_until
            if user.locked_until.tzinfo is not None
            else user.locked_until.replace(tzinfo=UTC)
        )
        if locked_until > now:
            record_audit_event(
                db,
                organization_id=org.id,
                actor_user_id=user.id,
                actor_email=user.email,
                action="auth.login.blocked_locked",
                resource_type="user",
                resource_id=str(user.id),
                outcome="failure",
                source_ip=ip_address,
            )
            db.commit()
            raise AuthenticationError(
                "Account temporarily locked due to repeated failed attempts.",
                error_code="ACCOUNT_LOCKED",
            )

    if not verify_password(payload.password, user.password_hash):
        user.failed_login_attempts += 1
        if user.failed_login_attempts >= settings.max_failed_login_attempts:
            user.locked_until = now + timedelta(minutes=settings.lockout_duration_minutes)
        record_audit_event(
            db,
            organization_id=org.id,
            actor_user_id=user.id,
            actor_email=user.email,
            action="auth.login.failed",
            resource_type="user",
            resource_id=str(user.id),
            outcome="failure",
            source_ip=ip_address,
            details={"failed_attempts": user.failed_login_attempts},
        )
        db.commit()
        raise AuthenticationError("Invalid organization or credentials.")

    if user.mfa_enabled and not _verify_mfa_or_backup(db, user, payload.mfa_code):
        record_audit_event(
            db,
            organization_id=org.id,
            actor_user_id=user.id,
            actor_email=user.email,
            action="auth.mfa.failed",
            resource_type="user",
            resource_id=str(user.id),
            outcome="failure",
            source_ip=ip_address,
        )
        db.commit()
        raise AuthenticationError("Valid MFA verification code is required.", error_code="MFA_REQUIRED")

    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now
    user.last_login_ip = ip_address

    tokens = _issue_session_tokens(
        db,
        user=user,
        settings=settings,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    record_audit_event(
        db,
        organization_id=org.id,
        actor_user_id=user.id,
        actor_email=user.email,
        action="auth.login.success",
        resource_type="session",
        source_ip=ip_address,
    )
    db.commit()
    return tokens


def rotate_refresh_token(
    db: Session,
    cache: RedisClientAdapter,
    settings: Settings,
    refresh_token: str,
    *,
    ip_address: str = "unknown",
    user_agent: str = "unknown",
) -> TokenPairResponse:
    """Validate and revoke the presented refresh token and issue a fresh token pair."""
    payload = decode_token(refresh_token, settings=settings, expected_type="refresh")
    old_jti = str(payload["jti"])
    if is_jti_revoked(cache, old_jti):
        raise AuthenticationError("Refresh token has been revoked.", error_code="TOKEN_REVOKED")

    session_row = db.scalar(select(UserSession).where(UserSession.refresh_jti == old_jti))
    if session_row is None or session_row.revoked_at is not None:
        raise AuthenticationError("Session is no longer active.", error_code="SESSION_REVOKED")

    user = db.get(User, uuid.UUID(str(payload["sub"])))
    if user is None or user.status != "active":
        raise AuthenticationError("User account is inactive.")

    session_row.revoked_at = datetime.now(UTC)
    revoke_jti(cache, old_jti, ttl_seconds=settings.refresh_token_expire_days * 86400)

    tokens = _issue_session_tokens(
        db,
        user=user,
        settings=settings,
        ip_address=ip_address,
        user_agent=user_agent,
    )
    db.commit()
    return tokens


def revoke_session_by_access_or_refresh(
    db: Session,
    cache: RedisClientAdapter,
    settings: Settings,
    *,
    user: User,
    access_jti: str,
    refresh_token: str | None = None,
) -> None:
    """Revoke the active access JTI and optional refresh session on logout."""
    revoke_jti(cache, access_jti, ttl_seconds=settings.access_token_expire_minutes * 60)
    if refresh_token:
        payload = decode_token(refresh_token, settings=settings, expected_type="refresh")
        refresh_jti = str(payload["jti"])
        revoke_jti(cache, refresh_jti, ttl_seconds=settings.refresh_token_expire_days * 86400)
        session_row = db.scalar(select(UserSession).where(UserSession.refresh_jti == refresh_jti))
        if session_row is not None and session_row.revoked_at is None:
            session_row.revoked_at = datetime.now(UTC)

    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        actor_email=user.email,
        action="auth.logout",
        resource_type="session",
    )
    db.commit()


def build_user_profile(db: Session, user: User) -> AuthenticatedUserResponse:
    """Construct AuthenticatedUserResponse with effective roles and permissions."""
    org = db.get(Organization, user.organization_id)
    roles, permissions = get_user_roles_and_permissions(db, user.id)
    return AuthenticatedUserResponse(
        id=user.id,
        organization_id=user.organization_id,
        organization_slug=org.slug if org else "",
        email=user.email,
        full_name=user.full_name,
        status=user.status,
        is_privileged=user.is_privileged,
        mfa_enabled=user.mfa_enabled,
        roles=roles,
        permissions=permissions,
        last_login_at=user.last_login_at,
    )
