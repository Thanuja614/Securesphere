"""Tests for Sigma YAML detection rules, brute-force threshold alerts, deduplication, and triage."""

from __future__ import annotations

from fastapi.testclient import TestClient


def _auth_headers(client: TestClient) -> dict[str, str]:
    client.post(
        "/api/v1/auth/bootstrap",
        json={
            "organization_name": "DetectOps",
            "organization_slug": "detectops",
            "admin_email": "soc@detectops.example.com",
            "admin_full_name": "SOC Lead",
            "password": "Str0ng!Password#2026",
        },
    )
    login = client.post(
        "/api/v1/auth/login",
        json={
            "organization_slug": "detectops",
            "email": "soc@detectops.example.com",
            "password": "Str0ng!Password#2026",
        },
    )
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_sigma_rule_evaluation_bruteforce_and_triage(client: TestClient) -> None:
    headers = _auth_headers(client)

    # Create a custom Sigma YAML rule
    sigma_yaml = """
title: Suspicious Certutil Download
level: high
detection:
  selection:
    process_name|contains: certutil
    message|contains: urlcache
"""
    rule_resp = client.post(
        "/api/v1/detection/rules",
        headers=headers,
        json={
            "name": "Certutil Ingress Activity",
            "description": "Detects certutil download attempts",
            "rule_type": "sigma",
            "sigma_yaml": sigma_yaml,
            "mitre_tactic": "Command and Control",
            "mitre_technique": "T1105",
        },
    )
    assert rule_resp.status_code == 201

    # Ingest 5 failed SSH logins from one IP + 1 encoded PowerShell event
    failed_lines = "\n".join(
        f"<34>2026-12-09T11:0{i}:00Z bastion-01 sshd[90{i}]: Failed password for admin from 198.51.100.22"
        for i in range(5)
    )
    ps_line = (
        "<34>2026-12-09T11:08:00Z wkst-09 agent[71]: "
        "powershell -enc SQBFAFgA executed by user jsmith"
    )
    ingest = client.post(
        "/api/v1/logs/ingest",
        headers=headers,
        json={"log_format": "syslog", "raw_payload": f"{failed_lines}\n{ps_line}"},
    )
    assert ingest.status_code == 201

    # Evaluate detection rules
    run_resp = client.post("/api/v1/detection/evaluate", headers=headers)
    assert run_resp.status_code == 200
    assert run_resp.json()["alerts_created"] >= 2

    # Re-evaluating deduplicates instead of creating duplicate open alerts
    rerun_resp = client.post("/api/v1/detection/evaluate", headers=headers)
    assert rerun_resp.status_code == 200
    assert rerun_resp.json()["alerts_created"] == 0
    assert rerun_resp.json()["alerts_updated"] >= 2

    alerts = client.get("/api/v1/detection/alerts", headers=headers).json()
    assert alerts["total"] >= 2
    first_alert = alerts["items"][0]
    assert first_alert["explanation"]

    # Triage alert as false positive
    triaged = client.patch(
        f"/api/v1/detection/alerts/{first_alert['id']}",
        headers=headers,
        json={"status": "false_positive"},
    )
    assert triaged.status_code == 200
    assert triaged.json()["status"] == "false_positive"
