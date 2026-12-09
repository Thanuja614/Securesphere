"""Authentication, token, and session Pydantic contracts."""

from __future__ import annotations

import uuid
from datetime import datetime

from pydantic import BaseModel, EmailStr, Field


class BootstrapOrganizationRequest(BaseModel):
    """Creates the initial organization and administrator account."""

    organization_name: str = Field(min_length=2, max_length=160)
    organization_slug: str = Field(min_length=2, max_length=80, pattern=r"^[a-z0-9-]+$")
    admin_email: EmailStr
    admin_full_name: str = Field(min_length=2, max_length=160)
    password: str = Field(min_length=8, max_length=128)


class LoginRequest(BaseModel):
    """Email/password credentials scoped to an organization slug."""

    organization_slug: str = Field(min_length=2, max_length=80)
    email: EmailStr
    password: str = Field(min_length=1, max_length=128)
    mfa_code: str | None = Field(default=None, min_length=6, max_length=16)


class RefreshTokenRequest(BaseModel):
    """Refresh token payload for access/refresh rotation."""

    refresh_token: str = Field(min_length=16)


class ChangePasswordRequest(BaseModel):
    """Authenticated user password rotation request."""

    current_password: str = Field(min_length=1, max_length=128)
    new_password: str = Field(min_length=8, max_length=128)


class TokenPairResponse(BaseModel):
    """Issued JWT access and refresh token pair."""

    access_token: str
    refresh_token: str
    token_type: str = "bearer"  # noqa: S105
    expires_in: int
    mfa_required: bool = False


class AuthenticatedUserResponse(BaseModel):
    """Current authenticated operator profile and effective permissions."""

    id: uuid.UUID
    organization_id: uuid.UUID
    organization_slug: str
    email: EmailStr
    full_name: str
    status: str
    is_privileged: bool
    mfa_enabled: bool
    roles: list[str]
    permissions: list[str]
    last_login_at: datetime | None = None


class MFAEnrollResponse(BaseModel):
    """TOTP enrollment secret, otpauth URI, and plaintext one-time backup codes."""

    secret: str
    provisioning_uri: str
    backup_codes: list[str]


class MFAVerifyRequest(BaseModel):
    """TOTP verification code to activate or validate MFA."""

    code: str = Field(min_length=6, max_length=16)


class MFADisableRequest(BaseModel):
    """Authenticated verification to disable MFA on an account."""

    password: str = Field(min_length=1, max_length=128)
    code: str = Field(min_length=6, max_length=16)
