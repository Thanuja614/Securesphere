"""Tests for multi-format log parsers (JSON, CSV, Syslog, CEF), normalization, search, and stats."""

from __future__ import annotations

from fastapi.testclient import TestClient

from app.engines.log_parser import parse_cef_logs, parse_csv_logs, parse_json_logs, parse_syslog_logs


def _auth_headers(client: TestClient) -> dict[str, str]:
    client.post(
        "/api/v1/auth/bootstrap",
        json={
            "organization_name": "LogOps Corp",
            "organization_slug": "logops",
            "admin_email": "siem@logops.example.com",
            "admin_full_name": "SIEM Admin",
            "password": "Str0ng!Password#2026",
        },
    )
    login = client.post(
        "/api/v1/auth/login",
        json={
            "organization_slug": "logops",
            "email": "siem@logops.example.com",
            "password": "Str0ng!Password#2026",
        },
    )
    return {"Authorization": f"Bearer {login.json()['access_token']}"}


def test_parsers_handle_json_csv_syslog_and_cef() -> None:
    json_events = parse_json_logs(
        '{"timestamp":"2026-12-09T10:00:00Z","action":"user_login","outcome":"failure",'
        '"user":"jdoe","src_ip":"192.0.2.50","message":"Failed password for jdoe"}'
    )
    assert len(json_events) == 1
    assert json_events[0].category == "authentication"
    assert json_events[0].severity == "medium"

    csv_events = parse_csv_logs(
        "timestamp,action,severity,src_ip,dst_port,message\n"
        "2026-12-09T10:01:00Z,firewall_drop,high,198.51.100.8,443,Blocked outbound TLS\n"
    )
    assert len(csv_events) == 1
    assert csv_events[0].category == "network"
    assert csv_events[0].destination_port == 443

    syslog_events = parse_syslog_logs(
        "<34>2026-12-09T10:02:00Z auth-gw-01 sshd[1922]: "
        "Failed password for invalid user admin from 203.0.113.9 port 51234 ssh2"
    )
    assert len(syslog_events) == 1
    assert syslog_events[0].actor_username == "admin"
    assert syslog_events[0].source_ip == "203.0.113.9"

    cef_events = parse_cef_logs(
        "CEF:0|SecVendor|EDR|2.1|100|Suspicious PowerShell Exec|8|"
        "src=10.1.2.9 dhost=wkst-04 suser=bob outcome=blocked"
    )
    assert len(cef_events) == 1
    assert cef_events[0].severity == "high"
    assert cef_events[0].hostname == "wkst-04"


def test_log_source_ingestion_search_and_stats_api(client: TestClient) -> None:
    headers = _auth_headers(client)

    src = client.post(
        "/api/v1/logs/sources",
        headers=headers,
        json={
            "name": "Core Auth Syslog",
            "source_type": "linux_auth",
            "ingestion_format": "syslog",
            "retention_days": 30,
        },
    )
    assert src.status_code == 201
    src_id = src.json()["id"]

    ingest = client.post(
        "/api/v1/logs/ingest",
        headers=headers,
        json={
            "log_source_id": src_id,
            "log_format": "syslog",
            "raw_payload": (
                "<34>2026-12-09T10:05:00Z bastion-01 sshd[441]: "
                "Failed password for root from 203.0.113.44\n"
                "<38>2026-12-09T10:06:00Z bastion-01 sudo[445]: "
                "pam_unix(sudo:session): session opened for user alice\n"
            ),
        },
    )
    assert ingest.status_code == 201
    assert ingest.json()["ingested_count"] == 2

    search = client.get("/api/v1/logs/events?source_ip=203.0.113.44", headers=headers)
    assert search.status_code == 200
    assert search.json()["total"] == 1

    stats = client.get("/api/v1/logs/stats", headers=headers)
    assert stats.status_code == 200
    assert stats.json()["total_events"] == 2
    assert stats.json()["active_sources"] == 1
