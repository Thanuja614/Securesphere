"""Tests for Security Awareness, Policy Lifecycle, DR Readiness, SLA/Cost, Threat Hunting, and KB."""

from __future__ import annotations

from fastapi.testclient import TestClient


def _auth_headers(client: TestClient) -> dict[str, str]:
    client.post(
        "/api/v1/auth/bootstrap",
        json={
            "organization_name": "OpsSuiteSec",
            "organization_slug": "opssuitesec",
            "admin_email": "ops@opssuitesec.example.com",
            "admin_full_name": "Ops Lead",
            "password": "Str0ng!Password#2026",
        },
    )
    login = client.post(
        "/api/v1/auth/login",
        json={
            "organization_slug": "opssuitesec",
            "email": "ops@opssuitesec.example.com",
            "password": "Str0ng!Password#2026",
        },
    )
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_awareness_policy_dr_sla_threat_hunting_and_kb(client: TestClient) -> None:
    headers = _auth_headers(client)

    # 1. Security Awareness & Authorized Internal Phishing Training
    camp = client.post(
        "/api/v1/operations/awareness/campaigns",
        headers=headers,
        json={
            "title": "Q4 Executive Phishing Defense Drill",
            "campaign_type": "authorized_phishing_sim",
            "target_department": "finance",
            "authorized_by": "CISO Office",
            "assigned_count": 2,
        },
    )
    assert camp.status_code == 201
    camp_id = camp.json()["id"]

    comp = client.post(
        f"/api/v1/operations/awareness/campaigns/{camp_id}/completions",
        headers=headers,
        json={
            "learner_email": "analyst1@opssuitesec.example.com",
            "score_percent": 95.0,
            "phishing_reported": True,
            "phishing_clicked": False,
        },
    )
    assert comp.status_code == 201
    campaigns = client.get("/api/v1/operations/awareness/campaigns", headers=headers).json()
    assert campaigns[0]["completed_count"] == 1
    assert campaigns[0]["reported_count"] == 1

    # 2. Policy Lifecycle & Approval
    pol = client.post(
        "/api/v1/operations/policies",
        headers=headers,
        json={
            "policy_code": "POL-RET-01",
            "title": "Telemetry Log Retention Policy",
            "category": "data_retention",
            "version": "1.2",
            "retention_days": 730,
        },
    )
    assert pol.status_code == 201
    assert pol.json()["approval_status"] == "draft"
    approved = client.post(
        f"/api/v1/operations/policies/{pol.json()['id']}/approve",
        headers=headers,
    )
    assert approved.status_code == 200
    assert approved.json()["approval_status"] == "approved"
    assert len(client.get("/api/v1/operations/policies", headers=headers).json()) == 1

    # 3. Backup & Disaster Recovery Readiness
    dr = client.post(
        "/api/v1/operations/dr-plans",
        headers=headers,
        json={
            "plan_name": "PostgreSQL Primary Failover",
            "tier": "tier0",
            "rto_minutes": 30,
            "rpo_minutes": 5,
            "backup_encrypted": True,
            "immutable_backup": True,
            "drill_passed": True,
        },
    )
    assert dr.status_code == 201
    assert dr.json()["readiness_status"] == "ready"
    assert len(client.get("/api/v1/operations/dr-plans", headers=headers).json()) == 1

    # 4. Security SLA & Incident Cost Analysis
    cost = client.post(
        "/api/v1/operations/sla-costs",
        headers=headers,
        json={
            "incident_ref": "INC-0042",
            "severity": "critical",
            "sla_target_minutes": 60,
            "actual_resolution_minutes": 95,
            "containment_cost_usd": 1200.0,
            "downtime_cost_usd": 3500.0,
            "recovery_cost_usd": 800.0,
        },
    )
    assert cost.status_code == 201
    assert cost.json()["sla_breached"] is True
    assert cost.json()["total_cost_usd"] == 5500.0
    assert len(client.get("/api/v1/operations/sla-costs", headers=headers).json()) == 1

    # 5. Ingest a log event then execute a Threat Hunt against stored telemetry
    src = client.post(
        "/api/v1/logs/sources",
        headers=headers,
        json={"name": "hunt-endpoint-src", "source_type": "json", "format_hint": "json"},
    )
    assert src.status_code == 201
    ingest = client.post(
        "/api/v1/logs/ingest",
        headers=headers,
        json={
            "source_id": src.json()["id"],
            "raw_payload": (
                '{"event_type": "process_execution", "severity": "high", '
                '"hostname": "fin-ws-09", "process_name": "certutil.exe", '
                '"message": "Unexpected certutil URL cache fetch attempted"}'
            ),
            "format_hint": "json",
        },
    )
    assert ingest.status_code == 201

    hunt = client.post(
        "/api/v1/operations/threat-hunts",
        headers=headers,
        json={
            "hunt_name": "Living-off-the-Land Certutil Hunt",
            "hypothesis": "Adversaries or misconfigured scripts invoking certutil on workstations",
            "query_language": "keyword",
            "query_expression": "certutil",
            "mitre_tactic": "Defense Evasion",
        },
    )
    assert hunt.status_code == 201
    exec_res = client.post(
        f"/api/v1/operations/threat-hunts/{hunt.json()['id']}/execute",
        headers=headers,
    )
    assert exec_res.status_code == 200
    assert exec_res.json()["hunt"]["findings_count"] >= 1
    assert exec_res.json()["hunt"]["status"] == "findings_detected"
    assert len(client.get("/api/v1/operations/threat-hunts", headers=headers).json()) == 1

    # 6. Security Knowledge Base Runbook
    kb = client.post(
        "/api/v1/operations/knowledge-base",
        headers=headers,
        json={
            "slug": "runbook-certutil-triage",
            "title": "Certutil Ingress Tool Transfer Triage Guide",
            "category": "runbook",
            "mitre_technique": "T1105",
            "content_markdown": (
                "## Triage Steps\n1. Inspect command-line arguments\n2. Check parent process tree."
            ),
            "tags": ["windows", "lolbin", "triage"],
        },
    )
    assert kb.status_code == 201
    assert len(client.get("/api/v1/operations/knowledge-base", headers=headers).json()) == 1
