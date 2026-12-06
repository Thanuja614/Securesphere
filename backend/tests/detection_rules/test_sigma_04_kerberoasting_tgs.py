"""Automated Sigma detection rule verification for Kerberoasting Service Ticket Request Burst."""

from __future__ import annotations

from pathlib import Path

from app.engines.sigma_engine import evaluate_sigma_rule_against_events, parse_sigma_yaml

RULE_FILE = Path(__file__).resolve().parents[3] / "infrastructure/rules/sigma/sigma_04_kerberoasting_tgs.yml"


def test_sigma_04_kerberoasting_tgs_rule_matches_telemetry() -> None:
    parsed = parse_sigma_yaml(RULE_FILE.read_text(encoding="utf-8"))
    assert parsed["title"] == "Kerberoasting Service Ticket Request Burst"

    events = [
        {
            "id": "evt-04_kerberoasting_tgs-1",
            "source_ip": "198.51.100.44",
            "event_type": "app-kerberos_tgs-bin",
            "message": "observed RC4_HMAC during incident simulation",
        },
        {
            "id": "evt-04_kerberoasting_tgs-benign",
            "source_ip": "10.0.0.5",
            "event_type": "healthy-service",
            "message": "normal heartbeat",
        },
    ]
    findings = evaluate_sigma_rule_against_events(
        rule_id="rule-04_kerberoasting_tgs",
        rule_name=parsed["title"],
        severity="critical",
        detection_logic=parsed["detection"],
        events=events,
    )
    assert len(findings) == 1
    assert findings[0].event_ids == ["evt-04_kerberoasting_tgs-1"]
