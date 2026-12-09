"""Automated Defensive Recommendations & Predictive Risk Forecasting engine."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any


@dataclass(slots=True)
class ProposedRecommendation:
    category: str
    priority: str
    title: str
    rationale: str
    proposed_action: str
    expected_risk_reduction: float
    evidence_refs: dict[str, Any]


def generate_defensive_recommendations(
    *,
    critical_open_vulns: int,
    privileged_without_mfa: int,
    active_anomalies: int,
    anomalous_flows: int,
) -> list[ProposedRecommendation]:
    """Generate actionable human-approval-gated recommendations from live security findings."""
    recs: list[ProposedRecommendation] = []
    if critical_open_vulns > 0:
        recs.append(
            ProposedRecommendation(
                category="vulnerability_patching",
                priority="critical",
                title=f"Schedule Emergency Patching for {critical_open_vulns} Critical CVE Finding(s)",
                rationale=(
                    "Critical vulnerabilities on high-value assets expose direct remote exploitation paths."
                ),
                proposed_action=(
                    "Approve change window to deploy vendor-fixed versions and run verification scan."
                ),
                expected_risk_reduction=min(25.0, critical_open_vulns * 7.5),
                evidence_refs={"critical_open_vulns": critical_open_vulns},
            )
        )
    if privileged_without_mfa > 0:
        recs.append(
            ProposedRecommendation(
                category="identity_hardening",
                priority="high",
                title=f"Enforce TOTP MFA for {privileged_without_mfa} Privileged Account(s)",
                rationale="Privileged operators without MFA represent single-factor takeover exposure.",
                proposed_action="Require immediate MFA enrollment on next login and revoke legacy sessions.",
                expected_risk_reduction=min(20.0, privileged_without_mfa * 8.0),
                evidence_refs={"privileged_without_mfa": privileged_without_mfa},
            )
        )
    if active_anomalies > 0:
        recs.append(
            ProposedRecommendation(
                category="threat_containment",
                priority="high",
                title=f"Review {active_anomalies} ML Behavioral Anomalie(s) in Investigation Workspace",
                rationale="IsolationForest detected off-baseline authentication or network behavior.",
                proposed_action=(
                    "Analyst review of top anomaly entities and temporary credential rotation if confirmed."
                ),
                expected_risk_reduction=min(18.0, active_anomalies * 4.5),
                evidence_refs={"active_anomalies": active_anomalies},
            )
        )
    if anomalous_flows > 0:
        recs.append(
            ProposedRecommendation(
                category="network_egress",
                priority="medium",
                title=f"Inspect {anomalous_flows} Anomalous Outbound Network/DNS Flow(s)",
                rationale=(
                    "Unusual destination ports or high-entropy DNS queries indicate potential C2 activity."
                ),
                proposed_action=(
                    "Verify host process ownership and apply firewall egress block upon SOC approval."
                ),
                expected_risk_reduction=min(15.0, anomalous_flows * 3.5),
                evidence_refs={"anomalous_flows": anomalous_flows},
            )
        )
    return recs


def forecast_risk_trajectory(
    *,
    current_posture_score: float,
    open_critical_vulns: int,
    open_incidents: int,
    pending_recommendations_reduction: float,
) -> dict[str, Any]:
    """Simulate 30-day posture forecast with and without executing approved recommendations."""
    baseline_drift = max(-15.0, -(open_critical_vulns * 1.5 + open_incidents * 1.2))
    unmitigated_30d = round(max(0.0, min(100.0, current_posture_score + baseline_drift)), 1)
    mitigated_30d = round(
        max(0.0, min(100.0, current_posture_score + pending_recommendations_reduction)),
        1,
    )
    return {
        "current_posture_score": current_posture_score,
        "projected_30d_unmitigated": unmitigated_30d,
        "projected_30d_with_remediation": mitigated_30d,
        "net_posture_gain": round(mitigated_30d - unmitigated_30d, 1),
    }
