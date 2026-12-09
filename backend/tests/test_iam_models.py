"""Tests for IAM and Organization ORM models, constraints, relationships, and Alembic upgrade."""

from __future__ import annotations

import os
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy.exc import IntegrityError

from app.models import (
    AuditLog,
    Organization,
    PasswordPolicy,
    Permission,
    Role,
    RolePermission,
    User,
    UserRole,
    UserSession,
)


def test_iam_relationships_and_constraints(db_session) -> None:
    org = Organization(
        name="Apex Defense Corp",
        slug="apex-defense",
        industry="Financial Services",
        authorized_domains_csv="apex.internal,soc.apex.internal",
    )
    db_session.add(org)
    db_session.flush()
    policy = PasswordPolicy(organization=org, min_length=14)
    perm = Permission(code="incidents:escalate", module="incidents", description="Escalate incident")
    role = Role(organization_id=org.id, name="soc_lead", description="SOC Lead")
    user = User(
        organization_id=org.id,
        email="lead@apex.internal",
        full_name="Lead Analyst",
        password_hash="argon2-placeholder-hash",
        is_privileged=True,
    )
    db_session.add_all([policy, perm, role, user])
    db_session.flush()

    db_session.add(RolePermission(role_id=role.id, permission_id=perm.id))
    db_session.add(UserRole(user_id=user.id, role_id=role.id))
    db_session.add(
        UserSession(
            organization_id=org.id,
            user_id=user.id,
            refresh_jti="jti-session-001",
            ip_address="10.10.1.5",
            user_agent="pytest-agent",
            expires_at=datetime.now(UTC) + timedelta(days=7),
        )
    )
    db_session.add(
        AuditLog(
            organization_id=org.id,
            actor_user_id=user.id,
            actor_email=user.email,
            action="user.created",
            resource_type="user",
            resource_id=str(user.id),
            details={"role": "soc_lead"},
        )
    )
    db_session.commit()

    assert len(user.role_assignments) == 1
    assert user.role_assignments[0].role.permissions[0].permission.code == "incidents:escalate"
    assert len(user.sessions) == 1
    assert org.password_policy is not None
    assert org.password_policy.min_length == 14

    duplicate = User(
        organization_id=org.id,
        email="lead@apex.internal",
        full_name="Duplicate Analyst",
        password_hash="argon2-placeholder-hash",
    )
    db_session.add(duplicate)
    with pytest.raises(IntegrityError):
        db_session.commit()
    db_session.rollback()


def test_alembic_upgrade_head_runs_cleanly(tmp_path) -> None:
    backend_dir = Path(__file__).resolve().parent.parent
    db_path = tmp_path / "alembic_verify.db"
    env = os.environ.copy()
    env["DATABASE_URL"] = f"sqlite:///{db_path}"
    env["SECRET_KEY"] = "test-alembic-secret-key-at-least-32-chars"

    proc = subprocess.run(
        [sys.executable, "-m", "alembic", "upgrade", "head"],
        cwd=backend_dir,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 0, proc.stderr
