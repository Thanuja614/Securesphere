"""Automated Sigma detection rule verification for Cloud Object Storage Bucket Exposed Publicly."""

from __future__ import annotations

from pathlib import Path

from app.engines.sigma_engine import evaluate_sigma_rule_against_events, parse_sigma_yaml

RULE_FILE = Path(__file__).resolve().parents[3] / "infrastructure/rules/sigma/sigma_15_s3_public_acl.yml"


def test_sigma_15_s3_public_acl_rule_matches_telemetry() -> None:
    parsed = parse_sigma_yaml(RULE_FILE.read_text(encoding="utf-8"))
    assert parsed["title"] == "Cloud Object Storage Bucket Exposed Publicly"

    events = [
        {
            "id": "evt-15_s3_public_acl-1",
            "source_ip": "198.51.100.44",
            "event_type": "app-cspm_audit-bin",
            "message": "observed public-read-write during incident simulation",
        },
        {
            "id": "evt-15_s3_public_acl-benign",
            "source_ip": "10.0.0.5",
            "event_type": "healthy-service",
            "message": "normal heartbeat",
        },
    ]
    findings = evaluate_sigma_rule_against_events(
        rule_id="rule-15_s3_public_acl",
        rule_name=parsed["title"],
        severity="high",
        detection_logic=parsed["detection"],
        events=events,
    )
    assert len(findings) == 1
    assert findings[0].event_ids == ["evt-15_s3_public_acl-1"]
