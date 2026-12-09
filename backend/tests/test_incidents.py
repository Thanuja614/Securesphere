"""Tests for Incident Response lifecycle, tasks, timelines, evidence locker, escalation, and MTTR."""

from __future__ import annotations

from fastapi.testclient import TestClient


def _auth_headers(client: TestClient) -> dict[str, str]:
    client.post(
        "/api/v1/auth/bootstrap",
        json={
            "organization_name": "RespOps",
            "organization_slug": "respops",
            "admin_email": "ir@respops.example.com",
            "admin_full_name": "IR Lead",
            "password": "Str0ng!Password#2026",
        },
    )
    login = client.post(
        "/api/v1/auth/login",
        json={
            "organization_slug": "respops",
            "email": "ir@respops.example.com",
            "password": "Str0ng!Password#2026",
        },
    )
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_incident_lifecycle_tasks_evidence_escalation_and_closure(client: TestClient) -> None:
    headers = _auth_headers(client)

    created = client.post(
        "/api/v1/incidents",
        headers=headers,
        json={
            "title": "Suspected Credential Stuffing Against VPN Gateway",
            "summary": "Multiple anomalous login bursts observed from external ASNs.",
            "classification": "credential_attack",
            "severity": "high",
        },
    )
    assert created.status_code == 201
    inc = created.json()
    inc_id = inc["id"]
    assert inc["incident_number"] == "INC-0001"
    assert len(inc["timeline_entries"]) == 1

    # Add response task and mark done
    task = client.post(
        f"/api/v1/incidents/{inc_id}/tasks",
        headers=headers,
        json={"title": "Rotate VPN gateway service credentials", "assignee_email": "ir@respops.example.com"},
    )
    assert task.status_code == 201
    task_id = task.json()["id"]
    done = client.patch(
        f"/api/v1/incidents/{inc_id}/tasks/{task_id}",
        headers=headers,
        json={"status": "done"},
    )
    assert done.status_code == 200
    assert done.json()["status"] == "done"

    # Attach forensic evidence & escalate
    ev = client.post(
        f"/api/v1/incidents/{inc_id}/evidence",
        headers=headers,
        json={
            "evidence_type": "log_snapshot",
            "reference_uri": "s3://securesphere-evidence/inc-0001/auth.json",
            "sha256_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            "notes": "Normalized auth bursts",
        },
    )
    assert ev.status_code == 201

    esc = client.post(
        f"/api/v1/incidents/{inc_id}/escalate",
        headers=headers,
        json={"reason": "Privileged service account targeted"},
    )
    assert esc.status_code == 200
    assert esc.json()["escalation_level"] == 2

    # Close incident with post-incident findings
    closed = client.patch(
        f"/api/v1/incidents/{inc_id}",
        headers=headers,
        json={
            "status": "closed",
            "root_cause": "Legacy password-only VPN group lacked MFA enforcement.",
            "lessons_learned": "Enforced phishing-resistant MFA across all VPN profiles.",
        },
    )
    assert closed.status_code == 200
    detail = closed.json()
    assert detail["status"] == "closed"
    assert detail["resolved_at"] is not None
    assert len(detail["timeline_entries"]) >= 3

    metrics = client.get("/api/v1/incidents/metrics", headers=headers)
    assert metrics.status_code == 200
    assert metrics.json()["closed_incidents"] == 1
