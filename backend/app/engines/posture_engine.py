"""Explainable organizational Security Posture Scoring engine."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(slots=True)
class PostureResult:
    overall_score: float
    grade: str
    pillar_scores: dict[str, float]
    methodology_notes: list[str]


def compute_security_posture(
    *,
    critical_open_vulns: int,
    high_open_vulns: int,
    open_incidents: int,
    open_critical_alerts: int,
    mfa_adoption_percent: float,
    total_assets: int,
    quarantined_assets: int,
) -> PostureResult:
    """Calculate explainable 0-100 posture score across core security pillars."""
    vuln_score = max(0.0, 100.0 - (critical_open_vulns * 12.0 + high_open_vulns * 5.0))
    incident_score = max(0.0, 100.0 - open_incidents * 10.0)
    alert_score = max(0.0, 100.0 - open_critical_alerts * 14.0)
    identity_score = max(0.0, min(100.0, mfa_adoption_percent))
    exposure_penalty = (quarantined_assets / total_assets * 40.0) if total_assets > 0 else 0.0
    asset_score = max(0.0, round(100.0 - exposure_penalty, 2))

    weighted = (
        vuln_score * 0.25
        + incident_score * 0.25
        + alert_score * 0.20
        + identity_score * 0.20
        + asset_score * 0.10
    )
    overall = round(max(0.0, min(100.0, weighted)), 1)

    if overall >= 90:
        grade = "A"
    elif overall >= 78:
        grade = "B"
    elif overall >= 65:
        grade = "C"
    elif overall >= 50:
        grade = "D"
    else:
        grade = "F"

    notes = [
        (
            f"Vulnerability Hygiene ({vuln_score:.0f}/100): "
            f"{critical_open_vulns} critical, {high_open_vulns} high open."
        ),
        f"Incident Readiness ({incident_score:.0f}/100): {open_incidents} open incident(s).",
        f"Alert Backlog ({alert_score:.0f}/100): {open_critical_alerts} unmitigated critical alert(s).",
        f"Identity MFA Coverage ({identity_score:.0f}/100): {mfa_adoption_percent:.1f}% active operator MFA.",
    ]

    return PostureResult(
        overall_score=overall,
        grade=grade,
        pillar_scores={
            "vulnerability_hygiene": round(vuln_score, 1),
            "incident_readiness": round(incident_score, 1),
            "threat_containment": round(alert_score, 1),
            "identity_security": round(identity_score, 1),
            "asset_resilience": round(asset_score, 1),
        },
        methodology_notes=notes,
    )
