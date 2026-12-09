"""Tests for RBAC permission enforcement, user/role CRUD, password policies, sessions, and access reviews."""

from __future__ import annotations

from fastapi.testclient import TestClient


def _setup_org_and_admin(client: TestClient, slug: str = "aegis-ops") -> dict[str, str]:
    boot = client.post(
        "/api/v1/auth/bootstrap",
        json={
            "organization_name": f"Org {slug}",
            "organization_slug": slug,
            "admin_email": f"admin@{slug}.example.com",
            "admin_full_name": "Org Admin",
            "password": "Str0ng!Password#2026",
        },
    )
    assert boot.status_code == 201
    login = client.post(
        "/api/v1/auth/login",
        json={
            "organization_slug": slug,
            "email": f"admin@{slug}.example.com",
            "password": "Str0ng!Password#2026",
        },
    )
    assert login.status_code == 200
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_rbac_enforcement_user_management_and_access_review(client: TestClient) -> None:
    admin_headers = _setup_org_and_admin(client, "aegis-rbac")

    # Create a standard SOC analyst user
    created = client.post(
        "/api/v1/iam/users",
        headers=admin_headers,
        json={
            "email": "tier1@aegis-rbac.example.com",
            "full_name": "Tier 1 Analyst",
            "password": "Analyst!Password#2026",
            "role_names": ["soc_analyst"],
            "is_privileged": False,
        },
    )
    assert created.status_code == 201
    analyst_id = created.json()["id"]

    # Analyst authenticates
    analyst_login = client.post(
        "/api/v1/auth/login",
        json={
            "organization_slug": "aegis-rbac",
            "email": "tier1@aegis-rbac.example.com",
            "password": "Analyst!Password#2026",
        },
    )
    assert analyst_login.status_code == 200
    analyst_headers = {"Authorization": f"Bearer {analyst_login.json()['access_token']}"}

    # Analyst can read users, but is denied creating users or managing password policy (403)
    assert client.get("/api/v1/iam/users", headers=analyst_headers).status_code == 200
    assert (
        client.post(
            "/api/v1/iam/users",
            headers=analyst_headers,
            json={
                "email": "other@aegis-rbac.example.com",
                "full_name": "Unauthorized",
                "password": "Analyst!Password#2026",
            },
        ).status_code
        == 403
    )
    assert (
        client.patch(
            "/api/v1/iam/password-policy",
            headers=analyst_headers,
            json={"min_length": 16},
        ).status_code
        == 403
    )

    # Admin updates password policy and creates custom role
    policy_resp = client.patch(
        "/api/v1/iam/password-policy",
        headers=admin_headers,
        json={"min_length": 14},
    )
    assert policy_resp.status_code == 200
    assert policy_resp.json()["min_length"] == 14

    custom_role = client.post(
        "/api/v1/iam/roles",
        headers=admin_headers,
        json={
            "name": "incident_commander",
            "description": "Incident Commander",
            "permission_codes": ["incidents:read", "incidents:write", "audit:read"],
        },
    )
    assert custom_role.status_code == 201
    assert "audit:read" in custom_role.json()["permissions"]

    # Access review detects privileged admin without MFA
    review = client.get("/api/v1/iam/access-review", headers=admin_headers)
    assert review.status_code == 200
    report = review.json()
    assert report["total_users"] == 2
    assert report["privileged_without_mfa"] == 1
    assert len(report["findings"]) == 1

    # Admin suspends analyst and revokes their session
    sessions = client.get(f"/api/v1/iam/sessions?user_id={analyst_id}", headers=admin_headers)
    assert sessions.status_code == 200
    assert len(sessions.json()) == 1
    session_id = sessions.json()[0]["id"]
    assert client.delete(f"/api/v1/iam/sessions/{session_id}", headers=admin_headers).status_code == 200

    # Audit logs recorded actions
    logs = client.get("/api/v1/iam/audit-logs", headers=admin_headers)
    assert logs.status_code == 200
    assert logs.json()["total"] >= 4


def test_cross_tenant_isolation(client: TestClient) -> None:
    headers_org_a = _setup_org_and_admin(client, "tenant-alpha")
    headers_org_b = _setup_org_and_admin(client, "tenant-beta")

    users_a = client.get("/api/v1/iam/users", headers=headers_org_a).json()
    users_b = client.get("/api/v1/iam/users", headers=headers_org_b).json()
    assert users_a["total"] == 1
    assert users_b["total"] == 1
    assert users_a["items"][0]["email"] != users_b["items"][0]["email"]
