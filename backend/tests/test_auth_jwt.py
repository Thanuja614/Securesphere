"""Tests for Argon2id password hashing, JWT authentication, refresh rotation, lockout, and logout."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.core.security import hash_password, verify_password


def _bootstrap_and_login(client: TestClient) -> dict:
    boot = client.post(
        "/api/v1/auth/bootstrap",
        json={
            "organization_name": "CyberGrid Corp",
            "organization_slug": "cybergrid",
            "admin_email": "ciso@cybergrid.example.com",
            "admin_full_name": "Chief Security Officer",
            "password": "Str0ng!Password#2026",
        },
    )
    assert boot.status_code == 201
    profile = boot.json()
    assert profile["organization_slug"] == "cybergrid"
    assert "org_admin" in profile["roles"]
    assert "incidents:write" in profile["permissions"]

    login = client.post(
        "/api/v1/auth/login",
        json={
            "organization_slug": "cybergrid",
            "email": "ciso@cybergrid.example.com",
            "password": "Str0ng!Password#2026",
        },
    )
    assert login.status_code == 200
    return login.json()


def test_argon2_password_hashing_and_verification() -> None:
    hashed = hash_password("SecSphere#9911")
    assert hashed != "SecSphere#9911"
    assert verify_password("SecSphere#9911", hashed) is True
    assert verify_password("wrong-password", hashed) is False


def test_bootstrap_weak_password_rejected(client: TestClient) -> None:
    resp = client.post(
        "/api/v1/auth/bootstrap",
        json={
            "organization_name": "Weak Org",
            "organization_slug": "weak-org",
            "admin_email": "admin@weak.example.com",
            "admin_full_name": "Admin",
            "password": "password123",
        },
    )
    assert resp.status_code == 422
    assert resp.json()["error"]["code"] == "VALIDATION_ERROR"


def test_login_me_refresh_rotation_and_logout_revocation(client: TestClient) -> None:
    tokens = _bootstrap_and_login(client)
    headers = {"Authorization": f"Bearer {tokens['access_token']}"}

    me = client.get("/api/v1/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["email"] == "ciso@cybergrid.example.com"

    refreshed = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": tokens["refresh_token"]},
    )
    assert refreshed.status_code == 200
    new_tokens = refreshed.json()
    assert new_tokens["refresh_token"] != tokens["refresh_token"]

    # Reusing the rotated refresh token must fail
    reused = client.post(
        "/api/v1/auth/refresh",
        json={"refresh_token": tokens["refresh_token"]},
    )
    assert reused.status_code == 401

    logout_resp = client.post(
        "/api/v1/auth/logout",
        headers={"Authorization": f"Bearer {new_tokens['access_token']}"},
        json={"refresh_token": new_tokens["refresh_token"]},
    )
    assert logout_resp.status_code == 200

    # Revoked access token must no longer authenticate
    after_logout = client.get(
        "/api/v1/auth/me",
        headers={"Authorization": f"Bearer {new_tokens['access_token']}"},
    )
    assert after_logout.status_code == 401


def test_account_locks_after_repeated_failed_logins(client: TestClient) -> None:
    _bootstrap_and_login(client)
    for _ in range(5):
        failed = client.post(
            "/api/v1/auth/login",
            json={
                "organization_slug": "cybergrid",
                "email": "ciso@cybergrid.example.com",
                "password": "Incorrect!Password#0",
            },
        )
        assert failed.status_code == 401

    locked = client.post(
        "/api/v1/auth/login",
        json={
            "organization_slug": "cybergrid",
            "email": "ciso@cybergrid.example.com",
            "password": "Str0ng!Password#2026",
        },
    )
    assert locked.status_code == 401
    assert locked.json()["error"]["code"] == "ACCOUNT_LOCKED"
