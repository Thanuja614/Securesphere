"""SQLAlchemy ORM model registry for Alembic metadata discovery."""

from app.models.assets import Asset, AssetRelationship, AuthorizationScope, SoftwareInventory
from app.models.detection import DetectionRule, SecurityAlert
from app.models.iam import (
    AuditLog,
    MFABackupCode,
    Permission,
    Role,
    RolePermission,
    User,
    UserRole,
    UserSession,
)
from app.models.logs import LogSource, SecurityEvent
from app.models.organization import Organization, PasswordPolicy

__all__ = [
    "Asset",
    "AssetRelationship",
    "AuditLog",
    "AuthorizationScope",
    "DetectionRule",
    "LogSource",
    "MFABackupCode",
    "Organization",
    "PasswordPolicy",
    "Permission",
    "Role",
    "RolePermission",
    "SecurityAlert",
    "SecurityEvent",
    "SoftwareInventory",
    "User",
    "UserRole",
    "UserSession",
]
