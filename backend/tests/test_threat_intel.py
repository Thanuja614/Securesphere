"""Tests for STIX 2.1 bundle import/export, indicator reputation lookup, and expiry."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

from fastapi.testclient import TestClient


def _auth_headers(client: TestClient) -> dict[str, str]:
    client.post(
        "/api/v1/auth/bootstrap",
        json={
            "organization_name": "IntelOps",
            "organization_slug": "intelops",
            "admin_email": "ti@intelops.example.com",
            "admin_full_name": "Threat Intel Lead",
            "password": "Str0ng!Password#2026",
        },
    )
    login = client.post(
        "/api/v1/auth/login",
        json={
            "organization_slug": "intelops",
            "email": "ti@intelops.example.com",
            "password": "Str0ng!Password#2026",
        },
    )
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_stix_import_export_reputation_lookup_and_expiry(client: TestClient) -> None:
    headers = _auth_headers(client)

    past_ts = (datetime.now(UTC) - timedelta(days=2)).isoformat()
    bundle = {
        "type": "bundle",
        "id": "bundle--test-001",
        "objects": [
            {
                "type": "indicator",
                "id": "indicator--ip-1",
                "pattern": "[ipv4-addr:value = '198.51.100.88']",
                "labels": ["c2"],
                "confidence": 92,
                "valid_from": "2026-12-01T00:00:00Z",
            },
            {
                "type": "indicator",
                "id": "indicator--hash-1",
                "pattern": (
                    "[file:hashes.'SHA-256' = "
                    "'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855']"
                ),
                "labels": ["malware"],
                "confidence": 85,
                "valid_from": "2026-11-01T00:00:00Z",
                "valid_until": past_ts,
            },
            {
                "type": "relationship",
                "source_ref": "indicator--ip-1",
                "target_ref": "indicator--hash-1",
                "relationship_type": "drops",
            },
        ],
    }

    imported = client.post(
        "/api/v1/intel/stix/import",
        headers=headers,
        json={"source_name": "misp_community", "reliability": "A", "tlp": "GREEN", "bundle": bundle},
    )
    assert imported.status_code == 200
    assert imported.json()["inserted"] == 2
    assert imported.json()["relationships_created"] == 1

    lookup = client.get("/api/v1/intel/lookup?value=198.51.100.88", headers=headers)
    assert lookup.status_code == 200
    assert lookup.json()["matched"] is True
    assert lookup.json()["highest_confidence"] == 92

    # Expire past-due indicator
    expired = client.post("/api/v1/intel/expire", headers=headers)
    assert expired.status_code == 200
    assert expired.json()["expired_count"] == 1

    exported = client.get("/api/v1/intel/stix/export", headers=headers)
    assert exported.status_code == 200
    assert exported.json()["type"] == "bundle"
    assert len(exported.json()["objects"]) == 1
