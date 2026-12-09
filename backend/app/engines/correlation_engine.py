"""Cross-domain threat correlation engine assembling chronological attack timelines."""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from typing import Any


@dataclass(slots=True)
class CorrelatedCase:
    investigation_key: str
    title: str
    severity: str
    confidence_score: float
    kill_chain_stages: list[str]
    timeline: list[dict[str, Any]]
    first_seen_at: datetime
    last_seen_at: datetime


def _stage_for_signal(signal_type: str, category: str, outcome: str, message: str) -> str:
    lowered = message.lower()
    if signal_type == "network":
        return "Command and Control / Exfiltration"
    if signal_type == "ml_anomaly":
        return "Anomalous Behavior Detected"
    if category == "authentication":
        return "Credential Access" if outcome == "failure" else "Initial Access / Valid Accounts"
    if "sudo" in lowered or "privilege" in lowered:
        return "Privilege Escalation"
    if category == "process":
        return "Execution"
    return "Discovery / Defense Evasion"


def correlate_security_signals(
    *,
    events: list[dict[str, Any]],
    anomalies: list[dict[str, Any]],
    flows: list[dict[str, Any]],
) -> list[CorrelatedCase]:
    """Correlate disparate log, network, and ML signals by entity into investigations."""
    buckets: dict[str, list[dict[str, Any]]] = defaultdict(list)

    for ev in events:
        key = str(ev.get("actor_username") or ev.get("source_ip") or "").strip()
        if not key:
            continue
        stage = _stage_for_signal(
            "event",
            str(ev.get("category") or ""),
            str(ev.get("outcome") or ""),
            str(ev.get("message") or ""),
        )
        buckets[key].append(
            {
                "signal_type": "security_event",
                "timestamp": ev["event_timestamp"],
                "stage": stage,
                "severity": ev.get("severity", "info"),
                "summary": ev.get("message", ""),
                "ref_id": str(ev["id"]),
            }
        )

    for anom in anomalies:
        if not anom.get("is_anomaly"):
            continue
        key = str(anom.get("entity_key") or "").strip()
        if not key:
            continue
        buckets[key].append(
            {
                "signal_type": "ml_anomaly",
                "timestamp": anom["evaluated_at"],
                "stage": "Anomalous Behavior Detected",
                "severity": anom.get("risk_level", "high"),
                "summary": anom.get("explanation_summary", ""),
                "ref_id": str(anom["id"]),
            }
        )

    for fl in flows:
        if not fl.get("is_anomalous"):
            continue
        key = str(fl.get("source_ip") or "").strip()
        if not key:
            continue
        buckets[key].append(
            {
                "signal_type": "network_anomaly",
                "timestamp": fl["observed_at"],
                "stage": "Command and Control / Exfiltration",
                "severity": "high",
                "summary": (
                    f"{fl.get('protocol')} flow to {fl.get('destination_ip')}:"
                    f"{fl.get('destination_port')} ({fl.get('anomaly_reason')})"
                ),
                "ref_id": str(fl["id"]),
            }
        )

    cases: list[CorrelatedCase] = []
    for entity_key, items in buckets.items():
        stages = list(dict.fromkeys(i["stage"] for i in items))
        signal_types = {i["signal_type"] for i in items}
        # Only promote to a correlated investigation when >= 2 stages or >= 2 signal types or >= 4 events
        if len(stages) < 2 and len(signal_types) < 2 and len(items) < 4:
            continue

        ordered = sorted(items, key=lambda x: x["timestamp"])
        conf = min(98.0, 52.0 + len(stages) * 12.0 + len(signal_types) * 10.0 + min(len(items), 8) * 2.0)
        sev = "critical" if conf >= 85.0 else "high"
        timeline_serialized = [
            {
                "signal_type": entry["signal_type"],
                "timestamp": entry["timestamp"].isoformat(),
                "stage": entry["stage"],
                "severity": entry["severity"],
                "summary": entry["summary"],
                "ref_id": entry["ref_id"],
            }
            for entry in ordered
        ]
        cases.append(
            CorrelatedCase(
                investigation_key=entity_key,
                title=f"Correlated Multi-Stage Activity on {entity_key}",
                severity=sev,
                confidence_score=round(conf, 1),
                kill_chain_stages=stages,
                timeline=timeline_serialized,
                first_seen_at=ordered[0]["timestamp"],
                last_seen_at=ordered[-1]["timestamp"],
            )
        )

    return sorted(cases, key=lambda c: c.confidence_score, reverse=True)
