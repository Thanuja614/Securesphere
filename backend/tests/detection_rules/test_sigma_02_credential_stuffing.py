"""Automated Sigma detection rule verification for Credential Stuffing Spray Pattern."""

from __future__ import annotations

from pathlib import Path

from app.engines.sigma_engine import evaluate_sigma_rule_against_events, parse_sigma_yaml

RULE_FILE = Path(__file__).resolve().parents[3] / "infrastructure/rules/sigma/sigma_02_credential_stuffing.yml"


def test_sigma_02_credential_stuffing_rule_matches_telemetry() -> None:
    parsed = parse_sigma_yaml(RULE_FILE.read_text(encoding="utf-8"))
    assert parsed["title"] == "Credential Stuffing Spray Pattern"

    events = [
        {
            "id": "evt-02_credential_stuffing-1",
            "source_ip": "198.51.100.44",
            "event_type": "app-auth_failure-bin",
            "message": "observed invalid credentials during incident simulation",
        },
        {
            "id": "evt-02_credential_stuffing-benign",
            "source_ip": "10.0.0.5",
            "event_type": "healthy-service",
            "message": "normal heartbeat",
        },
    ]
    findings = evaluate_sigma_rule_against_events(
        rule_id="rule-02_credential_stuffing",
        rule_name=parsed["title"],
        severity="high",
        detection_logic=parsed["detection"],
        events=events,
    )
    assert len(findings) == 1
    assert findings[0].event_ids == ["evt-02_credential_stuffing-1"]
