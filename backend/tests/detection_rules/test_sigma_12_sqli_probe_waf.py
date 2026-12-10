"""Automated Sigma detection rule verification for SQL Injection Payload Signature in HTTP URI."""

from __future__ import annotations

from pathlib import Path

from app.engines.sigma_engine import evaluate_sigma_rule_against_events, parse_sigma_yaml

RULE_FILE = Path(__file__).resolve().parents[3] / "infrastructure/rules/sigma/sigma_12_sqli_probe_waf.yml"


def test_sigma_12_sqli_probe_waf_rule_matches_telemetry() -> None:
    parsed = parse_sigma_yaml(RULE_FILE.read_text(encoding="utf-8"))
    assert parsed["title"] == "SQL Injection Payload Signature in HTTP URI"

    events = [
        {
            "id": "evt-12_sqli_probe_waf-1",
            "source_ip": "198.51.100.44",
            "event_type": "app-http_waf-bin",
            "message": "observed UNION SELECT during incident simulation",
        },
        {
            "id": "evt-12_sqli_probe_waf-benign",
            "source_ip": "10.0.0.5",
            "event_type": "healthy-service",
            "message": "normal heartbeat",
        },
    ]
    findings = evaluate_sigma_rule_against_events(
        rule_id="rule-12_sqli_probe_waf",
        rule_name=parsed["title"],
        severity="high",
        detection_logic=parsed["detection"],
        events=events,
    )
    assert len(findings) == 1
    assert findings[0].event_ids == ["evt-12_sqli_probe_waf-1"]
