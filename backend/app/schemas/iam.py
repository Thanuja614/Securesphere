"""Pydantic schemas for Identity, RBAC, Password Policies, Sessions, and Audit Logs."""

from __future__ import annotations

import uuid
from datetime import datetime
from typing import Any, Literal

from pydantic import BaseModel, EmailStr, Field


class UserCreateRequest(BaseModel):
    email: EmailStr
    full_name: str = Field(min_length=2, max_length=160)
    password: str = Field(min_length=8, max_length=128)
    role_names: list[str] = Field(default_factory=lambda: ["soc_analyst"])
    is_privileged: bool = False


class UserUpdateRequest(BaseModel):
    full_name: str | None = Field(default=None, min_length=2, max_length=160)
    status: Literal["active", "suspended", "disabled"] | None = None
    is_privileged: bool | None = None
    role_names: list[str] | None = None


class UserSummaryResponse(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    email: EmailStr
    full_name: str
    status: str
    is_privileged: bool
    mfa_enabled: bool
    roles: list[str]
    last_login_at: datetime | None = None
    last_login_ip: str | None = None
    created_at: datetime


class PermissionResponse(BaseModel):
    id: uuid.UUID
    code: str
    module: str
    description: str


class RoleCreateRequest(BaseModel):
    name: str = Field(min_length=2, max_length=64, pattern=r"^[a-z0-9_]+$")
    description: str = Field(default="", max_length=255)
    permission_codes: list[str] = Field(default_factory=list)


class RoleUpdateRequest(BaseModel):
    description: str | None = Field(default=None, max_length=255)
    permission_codes: list[str] | None = None


class RoleResponse(BaseModel):
    id: uuid.UUID
    name: str
    description: str
    is_system: bool
    permissions: list[str]


class PasswordPolicyResponse(BaseModel):
    min_length: int
    require_uppercase: bool
    require_lowercase: bool
    require_digit: bool
    require_symbol: bool
    max_age_days: int
    history_count: int
    mfa_required_for_admins: bool


class PasswordPolicyUpdateRequest(BaseModel):
    min_length: int | None = Field(default=None, ge=8, le=64)
    require_uppercase: bool | None = None
    require_lowercase: bool | None = None
    require_digit: bool | None = None
    require_symbol: bool | None = None
    max_age_days: int | None = Field(default=None, ge=1, le=365)
    history_count: int | None = Field(default=None, ge=0, le=24)
    mfa_required_for_admins: bool | None = None


class UserSessionResponse(BaseModel):
    id: uuid.UUID
    user_id: uuid.UUID
    ip_address: str
    user_agent: str
    expires_at: datetime
    revoked_at: datetime | None = None
    created_at: datetime


class AuditLogResponse(BaseModel):
    id: uuid.UUID
    actor_user_id: uuid.UUID | None = None
    actor_email: str
    action: str
    resource_type: str
    resource_id: str | None = None
    outcome: str
    source_ip: str | None = None
    details: dict[str, Any]
    created_at: datetime


class AccessReviewReportResponse(BaseModel):
    organization_id: uuid.UUID
    total_users: int
    active_users: int
    privileged_users: int
    privileged_without_mfa: int
    mfa_adoption_percent: float
    inactive_or_suspended_users: int
    findings: list[dict[str, Any]]
