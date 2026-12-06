"""Automated Sigma detection rule verification for Impossible Travel Geolocation Anomaly."""

from __future__ import annotations

from pathlib import Path

from app.engines.sigma_engine import evaluate_sigma_rule_against_events, parse_sigma_yaml

RULE_FILE = Path(__file__).resolve().parents[3] / "infrastructure/rules/sigma/sigma_03_impossible_travel.yml"


def test_sigma_03_impossible_travel_rule_matches_telemetry() -> None:
    parsed = parse_sigma_yaml(RULE_FILE.read_text(encoding="utf-8"))
    assert parsed["title"] == "Impossible Travel Geolocation Anomaly"

    events = [
        {
            "id": "evt-03_impossible_travel-1",
            "source_ip": "198.51.100.44",
            "event_type": "app-auth_success-bin",
            "message": "observed geo_velocity_exceeded during incident simulation",
        },
        {
            "id": "evt-03_impossible_travel-benign",
            "source_ip": "10.0.0.5",
            "event_type": "healthy-service",
            "message": "normal heartbeat",
        },
    ]
    findings = evaluate_sigma_rule_against_events(
        rule_id="rule-03_impossible_travel",
        rule_name=parsed["title"],
        severity="high",
        detection_logic=parsed["detection"],
        events=events,
    )
    assert len(findings) == 1
    assert findings[0].event_ids == ["evt-03_impossible_travel-1"]
