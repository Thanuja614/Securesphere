"""Tests for SOC Operations Dashboard aggregation and explainable Security Posture Scoring."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_soc_dashboard_aggregates_real_telemetry_and_posture_score(client: TestClient) -> None:
    client.post(
        "/api/v1/auth/bootstrap",
        json={
            "organization_name": "SocOps",
            "organization_slug": "socops",
            "admin_email": "soc@socops.example.com",
            "admin_full_name": "SOC Commander",
            "password": "Str0ng!Password#2026",
        },
    )
    login = client.post(
        "/api/v1/auth/login",
        json={
            "organization_slug": "socops",
            "email": "soc@socops.example.com",
            "password": "Str0ng!Password#2026",
        },
    )
    headers = {"Authorization": f"Bearer {login.json()['access_token']}"}

    # Ingest failed authentication events + encoded powershell alert trigger
    client.post(
        "/api/v1/logs/ingest",
        headers=headers,
        json={
            "log_format": "syslog",
            "raw_payload": (
                "<34>2026-12-09T11:00:00Z gw-01 sshd[11]: Failed password for root from 203.0.113.5\n"
                "<34>2026-12-09T11:01:00Z wkst-1 agent[22]: powershell -enc AAAA\n"
            ),
        },
    )
    client.post("/api/v1/detection/evaluate", headers=headers)

    overview = client.get("/api/v1/dashboard/overview", headers=headers)
    assert overview.status_code == 200
    data = overview.json()
    assert 0.0 <= data["security_health_score"] <= 100.0
    assert data["posture_grade"] in {"A", "B", "C", "D", "F"}
    assert data["total_events"] == 2
    assert data["failed_auth_events"] == 1
    assert data["critical_alerts"] >= 1
    assert len(data["methodology_notes"]) == 4
    assert len(data["recent_activities"]) >= 1
