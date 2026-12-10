"""Automated Sigma detection rule verification for Exposed API Private Key Committed in Pipeline."""

from __future__ import annotations

from pathlib import Path

from app.engines.sigma_engine import evaluate_sigma_rule_against_events, parse_sigma_yaml

RULE_FILE = Path(__file__).resolve().parents[3] / "infrastructure/rules/sigma/sigma_16_git_secret_leak.yml"


def test_sigma_16_git_secret_leak_rule_matches_telemetry() -> None:
    parsed = parse_sigma_yaml(RULE_FILE.read_text(encoding="utf-8"))
    assert parsed["title"] == "Exposed API Private Key Committed in Pipeline"

    events = [
        {
            "id": "evt-16_git_secret_leak-1",
            "source_ip": "198.51.100.44",
            "event_type": "app-dlp_scan-bin",
            "message": "observed PRIVATE KEY during incident simulation",
        },
        {
            "id": "evt-16_git_secret_leak-benign",
            "source_ip": "10.0.0.5",
            "event_type": "healthy-service",
            "message": "normal heartbeat",
        },
    ]
    findings = evaluate_sigma_rule_against_events(
        rule_id="rule-16_git_secret_leak",
        rule_name=parsed["title"],
        severity="critical",
        detection_logic=parsed["detection"],
        events=events,
    )
    assert len(findings) == 1
    assert findings[0].event_ids == ["evt-16_git_secret_leak-1"]
