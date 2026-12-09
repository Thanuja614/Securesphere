"""Tests for authorized asset scope guardrails, inventory CRUD, software, and relationships."""

from __future__ import annotations

from fastapi.testclient import TestClient


def _admin_headers(client: TestClient) -> dict[str, str]:
    client.post(
        "/api/v1/auth/bootstrap",
        json={
            "organization_name": "GridOps",
            "organization_slug": "gridops",
            "admin_email": "ops@gridops.example.com",
            "admin_full_name": "Ops Admin",
            "password": "Str0ng!Password#2026",
        },
    )
    login = client.post(
        "/api/v1/auth/login",
        json={
            "organization_slug": "gridops",
            "email": "ops@gridops.example.com",
            "password": "Str0ng!Password#2026",
        },
    )
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_authorized_scope_enforcement_and_asset_lifecycle(client: TestClient) -> None:
    headers = _admin_headers(client)

    # Without an authorization scope, discovery is blocked (403 ScopeViolation)
    blocked = client.post(
        "/api/v1/assets",
        headers=headers,
        json={"hostname": "db-01.gridops.internal", "ip_address": "10.20.1.15"},
    )
    assert blocked.status_code == 403
    assert blocked.json()["error"]["code"] == "AUTHORIZED_SCOPE_VIOLATION"

    # Configure authorized scope
    scope = client.post(
        "/api/v1/assets/scopes",
        headers=headers,
        json={
            "name": "Corporate Prod Subnet",
            "cidr_ranges": ["10.20.0.0/16"],
            "allowed_domains": ["gridops.internal"],
            "max_rate_per_sec": 20,
        },
    )
    assert scope.status_code == 201

    # Batch discovery enrolls authorized assets and rejects out-of-scope targets
    batch = client.post(
        "/api/v1/assets/discovery",
        headers=headers,
        json={
            "candidates": [
                {
                    "hostname": "db-01.gridops.internal",
                    "ip_address": "10.20.1.15",
                    "device_class": "database",
                    "criticality_score": 90,
                    "exposure": "internal",
                },
                {
                    "hostname": "api-gw.gridops.internal",
                    "ip_address": "10.20.2.10",
                    "device_class": "server",
                    "criticality_score": 80,
                    "exposure": "dmz",
                },
                {
                    "hostname": "external-target.unowned.net",
                    "ip_address": "198.51.100.77",
                    "device_class": "server",
                },
            ]
        },
    )
    assert batch.status_code == 200
    data = batch.json()
    assert len(data["enrolled"]) == 2
    assert len(data["rejected"]) == 1
    assert data["rejected"][0]["hostname"] == "external-target.unowned.net"

    db_asset_id = data["enrolled"][0]["id"]
    api_asset_id = data["enrolled"][1]["id"]

    # Add software inventory & asset relationship
    sw = client.post(
        f"/api/v1/assets/{db_asset_id}/software",
        headers=headers,
        json={
            "vendor": "PostgreSQL",
            "product": "postgresql-server",
            "version": "16.4",
            "cpe_uri": "cpe:2.3:a:postgresql:postgresql:16.4:*:*:*:*:*:*:*",
        },
    )
    assert sw.status_code == 201

    rel = client.post(
        f"/api/v1/assets/{api_asset_id}/relationships",
        headers=headers,
        json={
            "target_asset_id": db_asset_id,
            "relationship_type": "depends_on",
            "protocol_port": "TCP/5432",
        },
    )
    assert rel.status_code == 201

    listed = client.get("/api/v1/assets?device_class=database", headers=headers)
    assert listed.status_code == 200
    assert listed.json()["total"] == 1
