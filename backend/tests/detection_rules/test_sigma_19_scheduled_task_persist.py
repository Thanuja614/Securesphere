"""Automated Sigma detection rule verification for Suspicious Scheduled Task Persistence Creation."""

from __future__ import annotations

from pathlib import Path

from app.engines.sigma_engine import evaluate_sigma_rule_against_events, parse_sigma_yaml

RULE_FILE = Path(__file__).resolve().parents[3] / "infrastructure/rules/sigma/sigma_19_scheduled_task_persist.yml"


def test_sigma_19_scheduled_task_persist_rule_matches_telemetry() -> None:
    parsed = parse_sigma_yaml(RULE_FILE.read_text(encoding="utf-8"))
    assert parsed["title"] == "Suspicious Scheduled Task Persistence Creation"

    events = [
        {
            "id": "evt-19_scheduled_task_persist-1",
            "source_ip": "198.51.100.44",
            "process_name": "app-schtasks-bin",
            "message": "observed /create during incident simulation",
        },
        {
            "id": "evt-19_scheduled_task_persist-benign",
            "source_ip": "10.0.0.5",
            "process_name": "healthy-service",
            "message": "normal heartbeat",
        },
    ]
    findings = evaluate_sigma_rule_against_events(
        rule_id="rule-19_scheduled_task_persist",
        rule_name=parsed["title"],
        severity="medium",
        detection_logic=parsed["detection"],
        events=events,
    )
    assert len(findings) == 1
    assert findings[0].event_ids == ["evt-19_scheduled_task_persist-1"]
