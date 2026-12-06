"""Automated Sigma detection rule verification for Living-off-the-Land Certutil File Ingress."""

from __future__ import annotations

from pathlib import Path

from app.engines.sigma_engine import evaluate_sigma_rule_against_events, parse_sigma_yaml

RULE_FILE = Path(__file__).resolve().parents[3] / "infrastructure/rules/sigma/sigma_20_certutil_ingress_tool.yml"


def test_sigma_20_certutil_ingress_tool_rule_matches_telemetry() -> None:
    parsed = parse_sigma_yaml(RULE_FILE.read_text(encoding="utf-8"))
    assert parsed["title"] == "Living-off-the-Land Certutil File Ingress"

    events = [
        {
            "id": "evt-20_certutil_ingress_tool-1",
            "source_ip": "198.51.100.44",
            "process_name": "app-certutil-bin",
            "message": "observed -urlcache during incident simulation",
        },
        {
            "id": "evt-20_certutil_ingress_tool-benign",
            "source_ip": "10.0.0.5",
            "process_name": "healthy-service",
            "message": "normal heartbeat",
        },
    ]
    findings = evaluate_sigma_rule_against_events(
        rule_id="rule-20_certutil_ingress_tool",
        rule_name=parsed["title"],
        severity="high",
        detection_logic=parsed["detection"],
        events=events,
    )
    assert len(findings) == 1
    assert findings[0].event_ids == ["evt-20_certutil_ingress_tool-1"]
