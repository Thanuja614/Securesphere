"""Automated Sigma detection rule verification for AWS IAM Policy Privilege Escalation."""

from __future__ import annotations

from pathlib import Path

from app.engines.sigma_engine import evaluate_sigma_rule_against_events, parse_sigma_yaml

RULE_FILE = Path(__file__).resolve().parents[3] / "infrastructure/rules/sigma/sigma_09_aws_iam_privesc.yml"


def test_sigma_09_aws_iam_privesc_rule_matches_telemetry() -> None:
    parsed = parse_sigma_yaml(RULE_FILE.read_text(encoding="utf-8"))
    assert parsed["title"] == "AWS IAM Policy Privilege Escalation"

    events = [
        {
            "id": "evt-09_aws_iam_privesc-1",
            "source_ip": "198.51.100.44",
            "event_type": "app-cloudtrail-bin",
            "message": "observed AttachUserPolicy during incident simulation",
        },
        {
            "id": "evt-09_aws_iam_privesc-benign",
            "source_ip": "10.0.0.5",
            "event_type": "healthy-service",
            "message": "normal heartbeat",
        },
    ]
    findings = evaluate_sigma_rule_against_events(
        rule_id="rule-09_aws_iam_privesc",
        rule_name=parsed["title"],
        severity="critical",
        detection_logic=parsed["detection"],
        events=events,
    )
    assert len(findings) == 1
    assert findings[0].event_ids == ["evt-09_aws_iam_privesc-1"]
