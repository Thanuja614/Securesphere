"""TOTP Multi-Factor Authentication enrollment, verification, and backup code management."""

from __future__ import annotations

import secrets

import pyotp
from sqlalchemy import delete
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.exceptions import AuthenticationError, ConflictError
from app.core.security import hash_password, verify_password
from app.models.iam import MFABackupCode, User
from app.schemas.auth import MFAEnrollResponse
from app.services.audit_service import record_audit_event

BACKUP_CODE_COUNT = 8


def _generate_backup_codes(count: int = BACKUP_CODE_COUNT) -> list[str]:
    return [f"{secrets.token_hex(2).upper()}-{secrets.token_hex(2).upper()}" for _ in range(count)]


def enroll_mfa(db: Session, user: User, settings: Settings) -> MFAEnrollResponse:
    """Generate a new TOTP secret and single-use backup codes awaiting confirmation."""
    if user.mfa_enabled:
        raise ConflictError("MFA is already enabled on this account.")

    secret = pyotp.random_base32()
    user.mfa_secret = secret

    db.execute(delete(MFABackupCode).where(MFABackupCode.user_id == user.id))
    plaintext_codes = _generate_backup_codes()
    for code in plaintext_codes:
        db.add(MFABackupCode(user_id=user.id, code_hash=hash_password(code)))

    uri = pyotp.TOTP(secret).provisioning_uri(
        name=user.email,
        issuer_name=settings.mfa_issuer_name,
    )
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        actor_email=user.email,
        action="auth.mfa.enrolled",
        resource_type="user",
        resource_id=str(user.id),
    )
    db.commit()
    return MFAEnrollResponse(secret=secret, provisioning_uri=uri, backup_codes=plaintext_codes)


def activate_mfa(db: Session, user: User, code: str) -> None:
    """Confirm TOTP enrollment code and enable MFA enforcement."""
    if not user.mfa_secret:
        raise AuthenticationError("MFA enrollment has not been initiated.", error_code="MFA_NOT_ENROLLED")
    if not pyotp.TOTP(user.mfa_secret).verify(code.strip(), valid_window=1):
        raise AuthenticationError("Invalid MFA verification code.", error_code="INVALID_MFA_CODE")

    user.mfa_enabled = True
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        actor_email=user.email,
        action="auth.mfa.enabled",
        resource_type="user",
        resource_id=str(user.id),
    )
    db.commit()


def disable_mfa(db: Session, user: User, password: str, code: str) -> None:
    """Verify current password + TOTP code and disable MFA."""
    if not user.mfa_enabled or not user.mfa_secret:
        raise ConflictError("MFA is not enabled on this account.")
    if not verify_password(password, user.password_hash):
        raise AuthenticationError("Current password is incorrect.")
    if not pyotp.TOTP(user.mfa_secret).verify(code.strip(), valid_window=1):
        raise AuthenticationError("Invalid MFA verification code.", error_code="INVALID_MFA_CODE")

    user.mfa_enabled = False
    user.mfa_secret = None
    db.execute(delete(MFABackupCode).where(MFABackupCode.user_id == user.id))
    record_audit_event(
        db,
        organization_id=user.organization_id,
        actor_user_id=user.id,
        actor_email=user.email,
        action="auth.mfa.disabled",
        resource_type="user",
        resource_id=str(user.id),
    )
    db.commit()
