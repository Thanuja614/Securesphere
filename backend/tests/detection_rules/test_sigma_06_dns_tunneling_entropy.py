"""Automated Sigma detection rule verification for DNS Tunneling High-Entropy Subdomain Query."""

from __future__ import annotations

from pathlib import Path

from app.engines.sigma_engine import evaluate_sigma_rule_against_events, parse_sigma_yaml

RULE_FILE = Path(__file__).resolve().parents[3] / "infrastructure/rules/sigma/sigma_06_dns_tunneling_entropy.yml"


def test_sigma_06_dns_tunneling_entropy_rule_matches_telemetry() -> None:
    parsed = parse_sigma_yaml(RULE_FILE.read_text(encoding="utf-8"))
    assert parsed["title"] == "DNS Tunneling High-Entropy Subdomain Query"

    events = [
        {
            "id": "evt-06_dns_tunneling_entropy-1",
            "source_ip": "198.51.100.44",
            "protocol": "app-dns-bin",
            "message": "observed high_entropy_label during incident simulation",
        },
        {
            "id": "evt-06_dns_tunneling_entropy-benign",
            "source_ip": "10.0.0.5",
            "protocol": "healthy-service",
            "message": "normal heartbeat",
        },
    ]
    findings = evaluate_sigma_rule_against_events(
        rule_id="rule-06_dns_tunneling_entropy",
        rule_name=parsed["title"],
        severity="high",
        detection_logic=parsed["detection"],
        events=events,
    )
    assert len(findings) == 1
    assert findings[0].event_ids == ["evt-06_dns_tunneling_entropy-1"]
