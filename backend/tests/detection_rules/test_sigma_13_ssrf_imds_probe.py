"""Automated Sigma detection rule verification for Cloud Metadata Service SSRF Access Attempt."""

from __future__ import annotations

from pathlib import Path

from app.engines.sigma_engine import evaluate_sigma_rule_against_events, parse_sigma_yaml

RULE_FILE = Path(__file__).resolve().parents[3] / "infrastructure/rules/sigma/sigma_13_ssrf_imds_probe.yml"


def test_sigma_13_ssrf_imds_probe_rule_matches_telemetry() -> None:
    parsed = parse_sigma_yaml(RULE_FILE.read_text(encoding="utf-8"))
    assert parsed["title"] == "Cloud Metadata Service SSRF Access Attempt"

    events = [
        {
            "id": "evt-13_ssrf_imds_probe-1",
            "source_ip": "198.51.100.44",
            "event_type": "app-http_proxy-bin",
            "message": "observed 169.254.169.254 during incident simulation",
        },
        {
            "id": "evt-13_ssrf_imds_probe-benign",
            "source_ip": "10.0.0.5",
            "event_type": "healthy-service",
            "message": "normal heartbeat",
        },
    ]
    findings = evaluate_sigma_rule_against_events(
        rule_id="rule-13_ssrf_imds_probe",
        rule_name=parsed["title"],
        severity="critical",
        detection_logic=parsed["detection"],
        events=events,
    )
    assert len(findings) == 1
    assert findings[0].event_ids == ["evt-13_ssrf_imds_probe-1"]
