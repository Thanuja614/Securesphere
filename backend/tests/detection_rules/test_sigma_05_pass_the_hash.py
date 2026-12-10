"""Automated Sigma detection rule verification for NTLM Pass-the-Hash Lateral Movement."""

from __future__ import annotations

from pathlib import Path

from app.engines.sigma_engine import evaluate_sigma_rule_against_events, parse_sigma_yaml

RULE_FILE = Path(__file__).resolve().parents[3] / "infrastructure/rules/sigma/sigma_05_pass_the_hash.yml"


def test_sigma_05_pass_the_hash_rule_matches_telemetry() -> None:
    parsed = parse_sigma_yaml(RULE_FILE.read_text(encoding="utf-8"))
    assert parsed["title"] == "NTLM Pass-the-Hash Lateral Movement"

    events = [
        {
            "id": "evt-05_pass_the_hash-1",
            "source_ip": "198.51.100.44",
            "event_type": "app-ntlm_auth-bin",
            "message": "observed workstation_mismatch during incident simulation",
        },
        {
            "id": "evt-05_pass_the_hash-benign",
            "source_ip": "10.0.0.5",
            "event_type": "healthy-service",
            "message": "normal heartbeat",
        },
    ]
    findings = evaluate_sigma_rule_against_events(
        rule_id="rule-05_pass_the_hash",
        rule_name=parsed["title"],
        severity="critical",
        detection_logic=parsed["detection"],
        events=events,
    )
    assert len(findings) == 1
    assert findings[0].event_ids == ["evt-05_pass_the_hash-1"]
