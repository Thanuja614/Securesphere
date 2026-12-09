"""Cryptographic password hashing, complexity enforcement, JWT lifecycle, and revocation utilities."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from pwdlib import PasswordHash

from app.core.config import Settings
from app.core.exceptions import AuthenticationError, ValidationError
from app.db.redis_client import RedisClientAdapter

_password_hasher = PasswordHash.recommended()


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    return _password_hasher.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored Argon2id hash."""
    try:
        return _password_hasher.verify(plain_password, password_hash)
    except Exception:
        return False


def validate_password_complexity(
    password: str,
    *,
    min_length: int = 12,
    require_uppercase: bool = True,
    require_lowercase: bool = True,
    require_digit: bool = True,
    require_symbol: bool = True,
) -> None:
    """Validate plaintext password against organizational PasswordPolicy rules."""
    errors: list[str] = []
    if len(password) < min_length:
        errors.append(f"Password must be at least {min_length} characters long.")
    if require_uppercase and not any(ch.isupper() for ch in password):
        errors.append("Password must contain at least one uppercase letter.")
    if require_lowercase and not any(ch.islower() for ch in password):
        errors.append("Password must contain at least one lowercase letter.")
    if require_digit and not any(ch.isdigit() for ch in password):
        errors.append("Password must contain at least one digit.")
    if require_symbol and not any(not ch.isalnum() for ch in password):
        errors.append("Password must contain at least one special character.")

    if errors:
        raise ValidationError("Password does not meet security policy.", details={"requirements": errors})


def create_token(
    *,
    subject: str,
    organization_id: str,
    token_type: str,
    settings: Settings,
    expires_delta: timedelta,
    extra_claims: dict[str, Any] | None = None,
) -> tuple[str, str, datetime]:
    """Create a signed JWT token and return `(encoded_jwt, jti, expires_at)`."""
    now = datetime.now(UTC)
    expires_at = now + expires_delta
    jti = str(uuid.uuid4())
    payload: dict[str, Any] = {
        "sub": subject,
        "org_id": organization_id,
        "type": token_type,
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int(expires_at.timestamp()),
    }
    if extra_claims:
        payload.update(extra_claims)
    encoded = jwt.encode(payload, settings.secret_key, algorithm=settings.jwt_algorithm)
    return encoded, jti, expires_at


def decode_token(token: str, *, settings: Settings, expected_type: str) -> dict[str, Any]:
    """Decode and validate a JWT token's signature, expiration, and token type."""
    try:
        payload = jwt.decode(
            token,
            settings.secret_key,
            algorithms=[settings.jwt_algorithm],
            options={"require": ["sub", "org_id", "type", "jti", "exp", "iat"]},
        )
    except jwt.ExpiredSignatureError as exc:
        raise AuthenticationError("Authentication token has expired.", error_code="TOKEN_EXPIRED") from exc
    except jwt.PyJWTError as exc:
        raise AuthenticationError("Invalid authentication token.", error_code="INVALID_TOKEN") from exc

    if payload.get("type") != expected_type:
        raise AuthenticationError("Unexpected authentication token type.", error_code="INVALID_TOKEN_TYPE")
    return payload


def revoke_jti(cache: RedisClientAdapter, jti: str, ttl_seconds: int = 86400 * 7) -> None:
    """Record a revoked token JTI in Redis/fallback cache."""
    cache.set_value(f"revoked_jti:{jti}", "1", ttl_seconds=max(ttl_seconds, 60))


def is_jti_revoked(cache: RedisClientAdapter, jti: str) -> bool:
    """Return True if a token JTI has been revoked."""
    return cache.get_value(f"revoked_jti:{jti}") == "1"
