"""Automated Sigma detection rule verification for SSH Brute Force Login Burst."""

from __future__ import annotations

from pathlib import Path

from app.engines.sigma_engine import evaluate_sigma_rule_against_events, parse_sigma_yaml

RULE_FILE = Path(__file__).resolve().parents[3] / "infrastructure/rules/sigma/sigma_01_ssh_brute_force.yml"


def test_sigma_01_ssh_brute_force_rule_matches_telemetry() -> None:
    parsed = parse_sigma_yaml(RULE_FILE.read_text(encoding="utf-8"))
    assert parsed["title"] == "SSH Brute Force Login Burst"

    events = [
        {
            "id": "evt-01_ssh_brute_force-1",
            "source_ip": "198.51.100.44",
            "process_name": "app-sshd-bin",
            "message": "observed Failed password during incident simulation",
        },
        {
            "id": "evt-01_ssh_brute_force-benign",
            "source_ip": "10.0.0.5",
            "process_name": "healthy-service",
            "message": "normal heartbeat",
        },
    ]
    findings = evaluate_sigma_rule_against_events(
        rule_id="rule-01_ssh_brute_force",
        rule_name=parsed["title"],
        severity="high",
        detection_logic=parsed["detection"],
        events=events,
    )
    assert len(findings) == 1
    assert findings[0].event_ids == ["evt-01_ssh_brute_force-1"]
