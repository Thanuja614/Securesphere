"""FastAPI dependencies for database sessions, cache adapter, and JWT authentication."""

from __future__ import annotations

import uuid
from dataclasses import dataclass

from fastapi import Depends, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.exceptions import AuthenticationError, AuthorizationError
from app.core.security import decode_token, is_jti_revoked
from app.db.redis_client import RedisClientAdapter
from app.db.session import get_db
from app.models.iam import User
from app.services.auth_service import get_user_roles_and_permissions

bearer_scheme = HTTPBearer(auto_error=False)


def get_cache(request: Request) -> RedisClientAdapter:
    """Return shared Redis/fallback cache adapter stored on app state."""
    cache = getattr(request.app.state, "cache", None)
    if cache is None:
        settings: Settings = getattr(request.app.state, "settings", get_settings())
        cache = RedisClientAdapter(settings=settings, use_memory_fallback=(settings.app_env == "test"))
        request.app.state.cache = cache
    return cache


@dataclass(slots=True)
class CurrentPrincipal:
    """Authenticated operator context injected into protected endpoints."""

    user: User
    organization_id: uuid.UUID
    access_jti: str
    roles: list[str]
    permissions: set[str]


def get_current_principal(
    credentials: HTTPAuthorizationCredentials | None = Depends(bearer_scheme),
    settings: Settings = Depends(get_settings),
    db: Session = Depends(get_db),
    cache: RedisClientAdapter = Depends(get_cache),
) -> CurrentPrincipal:
    """Authenticate Bearer JWT access token and resolve current User + permissions."""
    if credentials is None or not credentials.credentials:
        raise AuthenticationError("Missing bearer authentication token.", error_code="MISSING_TOKEN")

    payload = decode_token(credentials.credentials, settings=settings, expected_type="access")
    jti = str(payload["jti"])
    if is_jti_revoked(cache, jti):
        raise AuthenticationError("Access token has been revoked.", error_code="TOKEN_REVOKED")

    user_id = uuid.UUID(str(payload["sub"]))
    user = db.get(User, user_id)
    if user is None or user.status != "active":
        raise AuthenticationError("Operator account is unavailable.", error_code="USER_INACTIVE")

    roles, perms = get_user_roles_and_permissions(db, user.id)
    return CurrentPrincipal(
        user=user,
        organization_id=user.organization_id,
        access_jti=jti,
        roles=roles,
        permissions=set(perms),
    )


def require_permission(permission_code: str):
    """Dependency factory enforcing RBAC capability permission on a route."""

    def _checker(principal: CurrentPrincipal = Depends(get_current_principal)) -> CurrentPrincipal:
        if permission_code not in principal.permissions:
            raise AuthorizationError(
                f"Missing required permission: {permission_code}",
                details={"required_permission": permission_code},
            )
        return principal

    return _checker
