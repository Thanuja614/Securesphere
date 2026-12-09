"""Tests for Attack Surface Management, Config Drift detection, and Consent-Based Endpoint Security."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient


def _auth_headers(client: TestClient) -> dict[str, str]:
    client.post(
        "/api/v1/auth/bootstrap",
        json={
            "organization_name": "EntSec",
            "organization_slug": "entsec",
            "admin_email": "sec@entsec.example.com",
            "admin_full_name": "Ent Sec",
            "password": "Str0ng!Password#2026",
        },
    )
    login = client.post(
        "/api/v1/auth/login",
        json={
            "organization_slug": "entsec",
            "email": "sec@entsec.example.com",
            "password": "Str0ng!Password#2026",
        },
    )
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_asm_config_drift_and_consent_endpoint_workflows(client: TestClient) -> None:
    headers = _auth_headers(client)

    # ASM flags expiring TLS cert
    soon = (datetime.now(UTC) + timedelta(days=5)).isoformat()
    exp = client.post(
        "/api/v1/enterprise/asm/exposures",
        headers=headers,
        json={
            "domain": "entsec.example.com",
            "subdomain": "portal.entsec.example.com",
            "exposed_service": "https",
            "port": 443,
            "tls_cert_expires_at": soon,
        },
    )
    assert exp.status_code == 201
    assert exp.json()["exposure_risk"] == "high"
    assert exp.json()["change_alert_active"] is True

    # Config drift detection
    drift = client.post(
        "/api/v1/enterprise/config/baselines",
        headers=headers,
        json={
            "baseline_name": "CIS Linux Benchmark",
            "control_key": "ssh.PermitRootLogin",
            "expected_value": "no",
            "actual_value": "yes",
        },
    )
    assert drift.status_code == 201
    assert drift.json()["drift_detected"] is True
    assert drift.json()["compliance_status"] == "non_compliant"

    # Endpoint registration requires explicit consent verification
    no_consent = client.post(
        "/api/v1/enterprise/endpoints",
        headers=headers,
        json={
            "hostname": "wkst-01.entsec.internal",
            "consent_verified": False,
        },
    )
    assert no_consent.status_code == 422

    ep = client.post(
        "/api/v1/enterprise/endpoints",
        headers=headers,
        json={
            "hostname": "wkst-01.entsec.internal",
            "consent_verified": True,
            "os_patch_level": "outdated",
        },
    )
    assert ep.status_code == 201
    assert ep.json()["health_status"] == "degraded"
