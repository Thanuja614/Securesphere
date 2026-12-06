"""Automated Sigma detection rule verification for Obfuscated Encoded PowerShell Execution."""

from __future__ import annotations

from pathlib import Path

from app.engines.sigma_engine import evaluate_sigma_rule_against_events, parse_sigma_yaml

RULE_FILE = Path(__file__).resolve().parents[3] / "infrastructure/rules/sigma/sigma_08_encoded_powershell.yml"


def test_sigma_08_encoded_powershell_rule_matches_telemetry() -> None:
    parsed = parse_sigma_yaml(RULE_FILE.read_text(encoding="utf-8"))
    assert parsed["title"] == "Obfuscated Encoded PowerShell Execution"

    events = [
        {
            "id": "evt-08_encoded_powershell-1",
            "source_ip": "198.51.100.44",
            "process_name": "app-powershell-bin",
            "message": "observed -EncodedCommand during incident simulation",
        },
        {
            "id": "evt-08_encoded_powershell-benign",
            "source_ip": "10.0.0.5",
            "process_name": "healthy-service",
            "message": "normal heartbeat",
        },
    ]
    findings = evaluate_sigma_rule_against_events(
        rule_id="rule-08_encoded_powershell",
        rule_name=parsed["title"],
        severity="critical",
        detection_logic=parsed["detection"],
        events=events,
    )
    assert len(findings) == 1
    assert findings[0].event_ids == ["evt-08_encoded_powershell-1"]
