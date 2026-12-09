"""Tests for cross-domain threat correlation, approval-gated recommendations, and risk forecasting."""

from __future__ import annotations

import json

from fastapi.testclient import TestClient


def _auth_headers(client: TestClient) -> dict[str, str]:
    client.post(
        "/api/v1/auth/bootstrap",
        json={
            "organization_name": "IntelCorr",
            "organization_slug": "intelcorr",
            "admin_email": "lead@intelcorr.example.com",
            "admin_full_name": "Sec Lead",
            "password": "Str0ng!Password#2026",
        },
    )
    login = client.post(
        "/api/v1/auth/login",
        json={
            "organization_slug": "intelcorr",
            "email": "lead@intelcorr.example.com",
            "password": "Str0ng!Password#2026",
        },
    )
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_correlation_timeline_approval_gated_recommendations_and_forecast(client: TestClient) -> None:
    headers = _auth_headers(client)

    # Multi-stage chain for actor jsmith: failed login -> successful login -> sudo privilege escalation
    events = [
        {
            "timestamp": "2026-12-09T09:00:00Z",
            "action": "login",
            "outcome": "failure",
            "user": "jsmith",
            "src_ip": "203.0.113.10",
            "message": "Failed password for jsmith",
        },
        {
            "timestamp": "2026-12-09T09:02:00Z",
            "action": "login",
            "outcome": "success",
            "user": "jsmith",
            "src_ip": "203.0.113.10",
            "message": "Accepted password for jsmith",
        },
        {
            "timestamp": "2026-12-09T09:04:00Z",
            "action": "sudo_exec",
            "outcome": "success",
            "user": "jsmith",
            "src_ip": "203.0.113.10",
            "message": "sudo: jsmith privilege escalation to root shell",
        },
    ]
    client.post(
        "/api/v1/logs/ingest",
        headers=headers,
        json={"log_format": "json", "raw_payload": json.dumps(events)},
    )

    cases = client.post("/api/v1/intelligence/correlate", headers=headers)
    assert cases.status_code == 200
    data = cases.json()
    assert len(data) == 1
    assert data[0]["investigation_key"] == "jsmith"
    assert len(data[0]["kill_chain_stages"]) == 3
    assert len(data[0]["timeline"]) == 3

    # Recommendations require explicit approval before execution
    recs = client.post("/api/v1/intelligence/recommendations/generate", headers=headers)
    assert recs.status_code == 200
    rec_list = recs.json()
    assert len(rec_list) >= 1
    rec_id = rec_list[0]["id"]

    # Executing without approval must be blocked
    blocked_exec = client.post(
        f"/api/v1/intelligence/recommendations/{rec_id}/decide",
        headers=headers,
        json={"decision": "executed"},
    )
    assert blocked_exec.status_code == 422

    approved = client.post(
        f"/api/v1/intelligence/recommendations/{rec_id}/decide",
        headers=headers,
        json={"decision": "approved"},
    )
    assert approved.status_code == 200
    assert approved.json()["status"] == "approved"

    executed = client.post(
        f"/api/v1/intelligence/recommendations/{rec_id}/decide",
        headers=headers,
        json={"decision": "executed"},
    )
    assert executed.status_code == 200
    assert executed.json()["status"] == "executed"

    forecast = client.get("/api/v1/intelligence/risk-forecast", headers=headers)
    assert forecast.status_code == 200
    assert "projected_30d_with_remediation" in forecast.json()
