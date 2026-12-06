"""Automated Sigma detection rule verification for Kubernetes Privileged Container Deployment."""

from __future__ import annotations

from pathlib import Path

from app.engines.sigma_engine import evaluate_sigma_rule_against_events, parse_sigma_yaml

RULE_FILE = Path(__file__).resolve().parents[3] / "infrastructure/rules/sigma/sigma_10_k8s_privileged_pod.yml"


def test_sigma_10_k8s_privileged_pod_rule_matches_telemetry() -> None:
    parsed = parse_sigma_yaml(RULE_FILE.read_text(encoding="utf-8"))
    assert parsed["title"] == "Kubernetes Privileged Container Deployment"

    events = [
        {
            "id": "evt-10_k8s_privileged_pod-1",
            "source_ip": "198.51.100.44",
            "event_type": "app-k8s_audit-bin",
            "message": "observed privileged=true during incident simulation",
        },
        {
            "id": "evt-10_k8s_privileged_pod-benign",
            "source_ip": "10.0.0.5",
            "event_type": "healthy-service",
            "message": "normal heartbeat",
        },
    ]
    findings = evaluate_sigma_rule_against_events(
        rule_id="rule-10_k8s_privileged_pod",
        rule_name=parsed["title"],
        severity="high",
        detection_logic=parsed["detection"],
        events=events,
    )
    assert len(findings) == 1
    assert findings[0].event_ids == ["evt-10_k8s_privileged_pod-1"]
