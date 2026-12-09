"""Tests for Compliance Intelligence, Approval-Gated Playbooks, and Executive Summary."""

from __future__ import annotations

from fastapi.testclient import TestClient


def _auth_headers(client: TestClient) -> dict[str, str]:
    client.post(
        "/api/v1/auth/bootstrap",
        json={
            "organization_name": "GovOps",
            "organization_slug": "govops",
            "admin_email": "ciso@govops.example.com",
            "admin_full_name": "CISO",
            "password": "Str0ng!Password#2026",
        },
    )
    login = client.post(
        "/api/v1/auth/login",
        json={
            "organization_slug": "govops",
            "email": "ciso@govops.example.com",
            "password": "Str0ng!Password#2026",
        },
    )
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_compliance_playbooks_approval_gate_and_executive_summary(client: TestClient) -> None:
    headers = _auth_headers(client)

    summary = client.get("/api/v1/governance/compliance/summary", headers=headers)
    assert summary.status_code == 200
    frameworks = {s["framework"]: s for s in summary.json()}
    assert {"ISO_27001", "NIST_CSF", "CIS_V8", "SOC_2"} <= set(frameworks)
    assert "does not constitute formal legal" in frameworks["ISO_27001"]["disclaimer"]

    controls = client.get("/api/v1/governance/compliance/controls?framework=CIS_V8", headers=headers).json()
    assert len(controls) == 2

    # Create approval-gated playbook
    pb = client.post(
        "/api/v1/governance/playbooks",
        headers=headers,
        json={
            "name": "Escalate Critical Alert & Notify SOC",
            "trigger_type": "alert_critical",
            "requires_approval": True,
            "actions": [
                {"type": "assign_analyst", "target": "tier2-oncall"},
                {"type": "create_incident", "target": "ir-queue"},
            ],
        },
    )
    assert pb.status_code == 201
    pb_id = pb.json()["id"]

    triggered = client.post(f"/api/v1/governance/playbooks/{pb_id}/trigger", headers=headers)
    assert triggered.status_code == 200
    exec_id = triggered.json()["id"]
    assert triggered.json()["status"] == "awaiting_approval"

    approved = client.post(
        f"/api/v1/governance/playbooks/executions/{exec_id}/approve",
        headers=headers,
    )
    assert approved.status_code == 200
    assert approved.json()["status"] == "executed"
    assert len(approved.json()["audit_steps"]) >= 3

    exec_summary = client.get("/api/v1/governance/executive-summary", headers=headers)
    assert exec_summary.status_code == 200
    assert len(exec_summary.json()["compliance_readiness"]) == 4
