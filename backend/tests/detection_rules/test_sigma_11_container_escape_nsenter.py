"""Automated Sigma detection rule verification for Container Namespace Breakout via nsenter."""

from __future__ import annotations

from pathlib import Path

from app.engines.sigma_engine import evaluate_sigma_rule_against_events, parse_sigma_yaml

RULE_FILE = Path(__file__).resolve().parents[3] / "infrastructure/rules/sigma/sigma_11_container_escape_nsenter.yml"


def test_sigma_11_container_escape_nsenter_rule_matches_telemetry() -> None:
    parsed = parse_sigma_yaml(RULE_FILE.read_text(encoding="utf-8"))
    assert parsed["title"] == "Container Namespace Breakout via nsenter"

    events = [
        {
            "id": "evt-11_container_escape_nsenter-1",
            "source_ip": "198.51.100.44",
            "process_name": "app-nsenter-bin",
            "message": "observed --target 1 during incident simulation",
        },
        {
            "id": "evt-11_container_escape_nsenter-benign",
            "source_ip": "10.0.0.5",
            "process_name": "healthy-service",
            "message": "normal heartbeat",
        },
    ]
    findings = evaluate_sigma_rule_against_events(
        rule_id="rule-11_container_escape_nsenter",
        rule_name=parsed["title"],
        severity="critical",
        detection_logic=parsed["detection"],
        events=events,
    )
    assert len(findings) == 1
    assert findings[0].event_ids == ["evt-11_container_escape_nsenter-1"]
