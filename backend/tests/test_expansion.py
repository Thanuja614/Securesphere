"""Tests for CSPM/Container Posture, DLP/Secrets Redaction, Forensics Custody, TPRM, and API Security."""

from __future__ import annotations

from fastapi.testclient import TestClient


def _auth_headers(client: TestClient) -> dict[str, str]:
    client.post(
        "/api/v1/auth/bootstrap",
        json={
            "organization_name": "ExpandSec",
            "organization_slug": "expandsec",
            "admin_email": "sec@expandsec.example.com",
            "admin_full_name": "Sec Architect",
            "password": "Str0ng!Password#2026",
        },
    )
    login = client.post(
        "/api/v1/auth/login",
        json={
            "organization_slug": "expandsec",
            "email": "sec@expandsec.example.com",
            "password": "Str0ng!Password#2026",
        },
    )
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_cloud_dlp_secrets_forensics_tprm_and_api_inventory(client: TestClient) -> None:
    headers = _auth_headers(client)

    # Cloud & Container misconfiguration evaluation
    cloud = client.post(
        "/api/v1/expansion/cloud-posture",
        headers=headers,
        json={
            "provider": "aws",
            "resource_type": "s3_bucket",
            "resource_identifier": "securesphere-backup-bucket",
            "is_public": True,
            "encryption_enabled": False,
        },
    )
    assert cloud.status_code == 201
    assert cloud.json()["posture_status"] == "non_compliant"
    assert len(cloud.json()["findings"]) == 2

    # DLP & Secrets scan redacts exposed key without persisting plaintext
    fake_key = "AKIA" + "1234567890ABCDEF"
    dlp = client.post(
        "/api/v1/expansion/dlp/scan",
        headers=headers,
        json={
            "source_location": "internal-repo/deploy.env",
            "channel": "repository",
            "content_sample": f"AWS_ACCESS_KEY_ID={fake_key}\nSSN=123-45-6789",
        },
    )
    assert dlp.status_code == 201
    findings = dlp.json()
    assert len(findings) == 2
    assert all(fake_key not in f["redacted_excerpt"] for f in findings)

    # Digital Forensics case & chain of custody
    case = client.post(
        "/api/v1/expansion/forensics/cases",
        headers=headers,
        json={"title": "Endpoint Memory Image Acquisition", "summary": "Voluntary IR image"},
    )
    assert case.status_code == 201
    case_id = case.json()["id"]
    custody = client.post(
        f"/api/v1/expansion/forensics/cases/{case_id}/custody",
        headers=headers,
        json={
            "artifact_label": "memdump_01.raw",
            "artifact_sha256": "a" * 64,
            "action": "acquired",
        },
    )
    assert custody.status_code == 201
    assert custody.json()["action"] == "acquired"

    # TPRM vendor & API inventory
    vendor = client.post(
        "/api/v1/expansion/tprm/vendors",
        headers=headers,
        json={
            "vendor_name": "CloudVault Backup Inc",
            "service_category": "Backup Storage",
            "data_access_tier": "confidential",
            "soc2_verified": False,
        },
    )
    assert vendor.status_code == 201
    assert vendor.json()["assessment_status"] == "review_required"

    api_inv = client.post(
        "/api/v1/expansion/api-inventory",
        headers=headers,
        json={
            "service_name": "legacy-billing-api",
            "base_url": "http://legacy.expandsec.internal",
            "auth_scheme": "none",
            "tls_enforced": False,
            "rate_limit_rpm": 0,
        },
    )
    assert api_inv.status_code == 201
    assert len(api_inv.json()["risk_findings"]) == 3

    # Verify list endpoints for UI consumption
    assert len(client.get("/api/v1/expansion/dlp/events", headers=headers).json()) >= 1
    cases = client.get("/api/v1/expansion/forensics/cases", headers=headers).json()
    assert len(cases) >= 1 and len(cases[0]["custody_events"]) == 1
    assert len(client.get("/api/v1/expansion/tprm/vendors", headers=headers).json()) >= 1
    assert len(client.get("/api/v1/expansion/api-inventory", headers=headers).json()) >= 1
