"""Automated Sigma detection rule verification for Internal Workstation Lateral RDP Pivot."""

from __future__ import annotations

from pathlib import Path

from app.engines.sigma_engine import evaluate_sigma_rule_against_events, parse_sigma_yaml

RULE_FILE = Path(__file__).resolve().parents[3] / "infrastructure/rules/sigma/sigma_18_lateral_rdp_pivot.yml"


def test_sigma_18_lateral_rdp_pivot_rule_matches_telemetry() -> None:
    parsed = parse_sigma_yaml(RULE_FILE.read_text(encoding="utf-8"))
    assert parsed["title"] == "Internal Workstation Lateral RDP Pivot"

    events = [
        {
            "id": "evt-18_lateral_rdp_pivot-1",
            "source_ip": "198.51.100.44",
            "event_type": "app-rdp_session-bin",
            "message": "observed non_jump_host during incident simulation",
        },
        {
            "id": "evt-18_lateral_rdp_pivot-benign",
            "source_ip": "10.0.0.5",
            "event_type": "healthy-service",
            "message": "normal heartbeat",
        },
    ]
    findings = evaluate_sigma_rule_against_events(
        rule_id="rule-18_lateral_rdp_pivot",
        rule_name=parsed["title"],
        severity="medium",
        detection_logic=parsed["detection"],
        events=events,
    )
    assert len(findings) == 1
    assert findings[0].event_ids == ["evt-18_lateral_rdp_pivot-1"]
