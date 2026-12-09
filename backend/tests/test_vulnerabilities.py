"""Tests for CVE feed import, software correlation, CVSS prioritization, and patch verification."""

from __future__ import annotations

from fastapi.testclient import TestClient


def _auth_headers(client: TestClient) -> dict[str, str]:
    client.post(
        "/api/v1/auth/bootstrap",
        json={
            "organization_name": "VulnOps",
            "organization_slug": "vulnops",
            "admin_email": "vm@vulnops.example.com",
            "admin_full_name": "VM Lead",
            "password": "Str0ng!Password#2026",
        },
    )
    login = client.post(
        "/api/v1/auth/login",
        json={
            "organization_slug": "vulnops",
            "email": "vm@vulnops.example.com",
            "password": "Str0ng!Password#2026",
        },
    )
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_cve_feed_import_asset_correlation_and_patch_verification(client: TestClient) -> None:
    headers = _auth_headers(client)

    # Enroll an asset with vulnerable OpenSSL software
    asset = client.post(
        "/api/v1/assets?enforce_scope=false",
        headers=headers,
        json={
            "hostname": "edge-gw.vulnops.internal",
            "ip_address": "10.30.1.5",
            "device_class": "server",
            "criticality_score": 95,
            "exposure": "internet",
        },
    ).json()

    sw = client.post(
        f"/api/v1/assets/{asset['id']}/software",
        headers=headers,
        json={
            "vendor": "OpenSSL",
            "product": "openssl",
            "version": "3.0.7",
        },
    )
    assert sw.status_code == 201

    # Import offline CVE feed
    feed = client.post(
        "/api/v1/vulnerabilities/import-feed",
        headers=headers,
        json={
            "items": [
                {
                    "cve_id": "CVE-2024-9001",
                    "title": "OpenSSL 3.0.x Buffer Overread",
                    "cvss_v3_score": 9.1,
                    "affected_product": "openssl",
                    "affected_version_prefix": "3.0.",
                    "fixed_version": "3.0.15",
                    "exploit_available": True,
                    "remediation_guidance": "Upgrade OpenSSL to 3.0.15 or later.",
                }
            ]
        },
    )
    assert feed.status_code == 200
    assert feed.json()["inserted"] == 1

    # Correlate CVEs across enrolled software
    corr = client.post("/api/v1/vulnerabilities/correlate", headers=headers)
    assert corr.status_code == 200
    assert corr.json()["findings_created"] == 1

    findings = client.get("/api/v1/vulnerabilities/findings", headers=headers).json()
    assert findings["total"] == 1
    finding_id = findings["items"][0]["id"]
    assert findings["items"][0]["priority_score"] > 80.0

    # Verify patch remediation
    patched = client.patch(
        f"/api/v1/vulnerabilities/findings/{finding_id}",
        headers=headers,
        json={"status": "patched", "patch_reference": "CHG-2026-441", "notes": "Upgraded to 3.0.15"},
    )
    assert patched.status_code == 200
    assert patched.json()["verified_by_email"] == "vm@vulnops.example.com"

    summary = client.get("/api/v1/vulnerabilities/summary", headers=headers).json()
    assert summary["patched_findings"] == 1
    assert summary["open_findings"] == 0
