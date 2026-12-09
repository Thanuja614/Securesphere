"""Authentication and session lifecycle API endpoints."""

from __future__ import annotations

from datetime import UTC, datetime

from fastapi import APIRouter, Depends, Request, status
from sqlalchemy.orm import Session

from app.api.v1.deps import CurrentPrincipal, get_cache, get_current_principal
from app.core.config import Settings, get_settings
from app.core.exceptions import AuthenticationError
from app.core.security import hash_password, validate_password_complexity, verify_password
from app.db.redis_client import RedisClientAdapter
from app.db.session import get_db
from app.schemas.auth import (
    AuthenticatedUserResponse,
    BootstrapOrganizationRequest,
    ChangePasswordRequest,
    LoginRequest,
    MFADisableRequest,
    MFAEnrollResponse,
    MFAVerifyRequest,
    RefreshTokenRequest,
    TokenPairResponse,
)
from app.schemas.common import MessageResponse
from app.services.audit_service import record_audit_event
from app.services.auth_service import (
    authenticate_user,
    bootstrap_organization_and_admin,
    build_user_profile,
    revoke_session_by_access_or_refresh,
    rotate_refresh_token,
)
from app.services.mfa_service import activate_mfa, disable_mfa, enroll_mfa

router = APIRouter(prefix="/auth", tags=["Authentication"])


@router.post(
    "/bootstrap",
    response_model=AuthenticatedUserResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Bootstrap a new tenant organization and initial administrator",
)
def bootstrap_organization(
    payload: BootstrapOrganizationRequest,
    request: Request,
    db: Session = Depends(get_db),
) -> AuthenticatedUserResponse:
    client_ip = request.client.host if request.client else "unknown"
    _, user = bootstrap_organization_and_admin(db, payload, source_ip=client_ip)
    return build_user_profile(db, user)


@router.post("/login", response_model=TokenPairResponse, summary="Authenticate and obtain JWT tokens")
def login(
    payload: LoginRequest,
    request: Request,
    db: Session = Depends(get_db),
    cache: RedisClientAdapter = Depends(get_cache),
    settings: Settings = Depends(get_settings),
) -> TokenPairResponse:
    client_ip = request.client.host if request.client else "unknown"
    user_agent = request.headers.get("User-Agent", "unknown")
    return authenticate_user(
        db,
        cache,
        settings,
        payload,
        ip_address=client_ip,
        user_agent=user_agent,
    )


@router.post("/refresh", response_model=TokenPairResponse, summary="Rotate refresh token for new tokens")
def refresh_tokens(
    payload: RefreshTokenRequest,
    request: Request,
    db: Session = Depends(get_db),
    cache: RedisClientAdapter = Depends(get_cache),
    settings: Settings = Depends(get_settings),
) -> TokenPairResponse:
    client_ip = request.client.host if request.client else "unknown"
    user_agent = request.headers.get("User-Agent", "unknown")
    return rotate_refresh_token(
        db,
        cache,
        settings,
        payload.refresh_token,
        ip_address=client_ip,
        user_agent=user_agent,
    )


@router.post("/logout", response_model=MessageResponse, summary="Revoke current access and refresh tokens")
def logout(
    payload: RefreshTokenRequest | None = None,
    principal: CurrentPrincipal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    cache: RedisClientAdapter = Depends(get_cache),
    settings: Settings = Depends(get_settings),
) -> MessageResponse:
    revoke_session_by_access_or_refresh(
        db,
        cache,
        settings,
        user=principal.user,
        access_jti=principal.access_jti,
        refresh_token=payload.refresh_token if payload else None,
    )
    return MessageResponse(message="Session revoked successfully.")


@router.get("/me", response_model=AuthenticatedUserResponse, summary="Get current authenticated operator")
def get_me(
    principal: CurrentPrincipal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> AuthenticatedUserResponse:
    return build_user_profile(db, principal.user)


@router.post("/change-password", response_model=MessageResponse, summary="Update current user password")
def change_password(
    payload: ChangePasswordRequest,
    principal: CurrentPrincipal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> MessageResponse:
    user = principal.user
    if not verify_password(payload.current_password, user.password_hash):
        raise AuthenticationError("Current password is incorrect.")

    validate_password_complexity(payload.new_password)
    user.password_hash = hash_password(payload.new_password)
    user.password_changed_at = datetime.now(UTC)
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        actor_email=user.email,
        action="auth.password.changed",
        resource_type="user",
        resource_id=str(user.id),
    )
    db.commit()
    return MessageResponse(message="Password updated successfully.")


@router.post("/mfa/enroll", response_model=MFAEnrollResponse, summary="Enroll TOTP MFA and backup codes")
def mfa_enroll(
    principal: CurrentPrincipal = Depends(get_current_principal),
    db: Session = Depends(get_db),
    settings: Settings = Depends(get_settings),
) -> MFAEnrollResponse:
    return enroll_mfa(db, principal.user, settings)


@router.post("/mfa/verify", response_model=MessageResponse, summary="Verify TOTP code to activate MFA")
def mfa_verify(
    payload: MFAVerifyRequest,
    principal: CurrentPrincipal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> MessageResponse:
    activate_mfa(db, principal.user, payload.code)
    return MessageResponse(message="Multi-factor authentication enabled.")


@router.post("/mfa/disable", response_model=MessageResponse, summary="Disable MFA after verification")
def mfa_disable(
    payload: MFADisableRequest,
    principal: CurrentPrincipal = Depends(get_current_principal),
    db: Session = Depends(get_db),
) -> MessageResponse:
    disable_mfa(db, principal.user, payload.password, payload.code)
    return MessageResponse(message="Multi-factor authentication disabled.")
