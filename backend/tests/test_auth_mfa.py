"""Tests for TOTP MFA enrollment, activation, backup code consumption, and disabling."""

from __future__ import annotations

import pyotp
from fastapi.testclient import TestClient


def test_mfa_enroll_verify_login_backup_code_and_disable(client: TestClient) -> None:
    boot = client.post(
        "/api/v1/auth/bootstrap",
        json={
            "organization_name": "Sentinel Org",
            "organization_slug": "sentinel-mfa",
            "admin_email": "secadmin@sentinel.example.com",
            "admin_full_name": "Sec Admin",
            "password": "Str0ng!Password#2026",
        },
    )
    assert boot.status_code == 201

    login_resp = client.post(
        "/api/v1/auth/login",
        json={
            "organization_slug": "sentinel-mfa",
            "email": "secadmin@sentinel.example.com",
            "password": "Str0ng!Password#2026",
        },
    )
    assert login_resp.status_code == 200
    headers = {"Authorization": f"Bearer {login_resp.json()['access_token']}"}

    enroll_resp = client.post("/api/v1/auth/mfa/enroll", headers=headers)
    assert enroll_resp.status_code == 200
    enroll_data = enroll_resp.json()
    secret = enroll_data["secret"]
    backup_codes = enroll_data["backup_codes"]
    assert len(backup_codes) == 8
    assert "otpauth://totp/" in enroll_data["provisioning_uri"]

    # Wrong code fails
    bad_verify = client.post("/api/v1/auth/mfa/verify", headers=headers, json={"code": "000000"})
    assert bad_verify.status_code == 401

    # Valid TOTP activates MFA
    totp_code = pyotp.TOTP(secret).now()
    good_verify = client.post("/api/v1/auth/mfa/verify", headers=headers, json={"code": totp_code})
    assert good_verify.status_code == 200

    # Login without MFA code is now rejected
    no_mfa_login = client.post(
        "/api/v1/auth/login",
        json={
            "organization_slug": "sentinel-mfa",
            "email": "secadmin@sentinel.example.com",
            "password": "Str0ng!Password#2026",
        },
    )
    assert no_mfa_login.status_code == 401
    assert no_mfa_login.json()["error"]["code"] == "MFA_REQUIRED"

    # Login with single-use backup code succeeds once, then cannot be reused
    backup_login = client.post(
        "/api/v1/auth/login",
        json={
            "organization_slug": "sentinel-mfa",
            "email": "secadmin@sentinel.example.com",
            "password": "Str0ng!Password#2026",
            "mfa_code": backup_codes[0],
        },
    )
    assert backup_login.status_code == 200

    reused_backup = client.post(
        "/api/v1/auth/login",
        json={
            "organization_slug": "sentinel-mfa",
            "email": "secadmin@sentinel.example.com",
            "password": "Str0ng!Password#2026",
            "mfa_code": backup_codes[0],
        },
    )
    assert reused_backup.status_code == 401

    # Disable MFA using TOTP code
    disable_resp = client.post(
        "/api/v1/auth/mfa/disable",
        headers=headers,
        json={"password": "Str0ng!Password#2026", "code": pyotp.TOTP(secret).now()},
    )
    assert disable_resp.status_code == 200

    me = client.get("/api/v1/auth/me", headers=headers)
    assert me.status_code == 200
    assert me.json()["mfa_enabled"] is False
