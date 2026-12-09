"""Sigma-compatible YAML rule parser, field matcher, and explainable alert generator."""

from __future__ import annotations

import hashlib
import re
from collections import defaultdict
from dataclasses import dataclass
from typing import Any

import yaml

from app.core.exceptions import ValidationError

SEVERITY_BASE_SCORE = {
    "critical": 92.0,
    "high": 76.0,
    "medium": 54.0,
    "low": 30.0,
    "info": 12.0,
}


@dataclass(slots=True)
class DetectionFinding:
    """Explainable detection output emitted before alert persistence/deduplication."""

    title: str
    description: str
    severity: str
    fingerprint: str
    priority_score: float
    event_ids: list[str]
    explanation: dict[str, Any]


def parse_sigma_yaml(sigma_yaml: str) -> dict[str, Any]:
    """Parse and validate a Sigma-compatible YAML rule definition."""
    try:
        parsed = yaml.safe_load(sigma_yaml)
    except yaml.YAMLError as exc:
        raise ValidationError("Invalid Sigma YAML syntax.", details={"error": str(exc)}) from exc

    if not isinstance(parsed, dict) or "detection" not in parsed or "title" not in parsed:
        raise ValidationError(
            "Sigma rule must define 'title' and 'detection' blocks.",
        )
    detection = parsed.get("detection")
    if not isinstance(detection, dict) or "selection" not in detection:
        raise ValidationError("Sigma detection block must include a 'selection' mapping.")
    return parsed


def _match_field(event_val: Any, operator: str, expected: Any) -> bool:
    if event_val is None:
        return False
    text = str(event_val).lower()
    values = expected if isinstance(expected, list) else [expected]

    if operator == "exact":
        return any(text == str(v).lower() for v in values)
    if operator == "contains":
        return any(str(v).lower() in text for v in values)
    if operator == "startswith":
        return any(text.startswith(str(v).lower()) for v in values)
    if operator == "endswith":
        return any(text.endswith(str(v).lower()) for v in values)
    if operator == "re":
        return any(bool(re.search(str(v), str(event_val), re.IGNORECASE)) for v in values)
    return False


def event_matches_selection(event_dict: dict[str, Any], selection: dict[str, Any]) -> list[str]:
    """Return list of matched selection clauses if event matches ALL clauses, else empty list."""
    matched_clauses: list[str] = []
    for raw_key, expected in selection.items():
        if "|" in raw_key:
            field_name, operator = raw_key.split("|", 1)
        else:
            field_name, operator = raw_key, "exact"
        val = event_dict.get(field_name)
        if not _match_field(val, operator, expected):
            return []
        matched_clauses.append(f"{field_name}:{operator}={expected}")
    return matched_clauses


def compute_alert_fingerprint(*parts: str) -> str:
    """Compute stable SHA-256 fingerprint for alert deduplication."""
    joined = "|".join(p.strip().lower() for p in parts if p)
    return hashlib.sha256(joined.encode("utf-8")).hexdigest()


def evaluate_sigma_rule_against_events(
    *,
    rule_id: str,
    rule_name: str,
    severity: str,
    detection_logic: dict[str, Any],
    events: list[dict[str, Any]],
) -> list[DetectionFinding]:
    """Evaluate a Sigma or threshold rule against normalized event dictionaries."""
    selection = detection_logic.get("selection") or {}
    threshold = int(detection_logic.get("threshold") or 1)
    group_by = detection_logic.get("group_by")

    matched_events: list[tuple[dict[str, Any], list[str]]] = []
    for ev in events:
        clauses = event_matches_selection(ev, selection)
        if clauses:
            matched_events.append((ev, clauses))

    if not matched_events:
        return []

    findings: list[DetectionFinding] = []
    if threshold <= 1 and not group_by:
        for ev, clauses in matched_events:
            entity = str(ev.get("source_ip") or ev.get("actor_username") or ev.get("hostname") or ev["id"])
            fp = compute_alert_fingerprint(rule_id, entity)
            base_score = SEVERITY_BASE_SCORE.get(severity, 50.0)
            findings.append(
                DetectionFinding(
                    title=f"{rule_name}: {entity}",
                    description=str(ev.get("message") or rule_name),
                    severity=severity,
                    fingerprint=fp,
                    priority_score=min(100.0, base_score),
                    event_ids=[str(ev["id"])],
                    explanation={
                        "rule_name": rule_name,
                        "matched_clauses": clauses,
                        "entity": entity,
                        "threshold_met": "1/1",
                    },
                )
            )
        return findings

    grouped: dict[str, list[tuple[dict[str, Any], list[str]]]] = defaultdict(list)
    for ev, clauses in matched_events:
        key = str(ev.get(group_by or "source_ip") or ev.get("actor_username") or "global")
        grouped[key].append((ev, clauses))

    for group_key, group_items in grouped.items():
        if len(group_items) < threshold:
            continue
        fp = compute_alert_fingerprint(rule_id, group_key)
        base_score = SEVERITY_BASE_SCORE.get(severity, 50.0)
        boost = min(15.0, (len(group_items) - threshold) * 2.0)
        findings.append(
            DetectionFinding(
                title=f"{rule_name} ({group_key} x{len(group_items)})",
                description=(
                    f"Threshold {len(group_items)}/{threshold} reached for "
                    f"{group_by or 'entity'}={group_key}."
                ),
                severity=severity,
                fingerprint=fp,
                priority_score=round(min(100.0, base_score + boost), 2),
                event_ids=[str(item[0]["id"]) for item in group_items],
                explanation={
                    "rule_name": rule_name,
                    "group_by": group_by or "source_ip",
                    "group_key": group_key,
                    "event_count": len(group_items),
                    "threshold": threshold,
                    "sample_clauses": group_items[0][1],
                },
            )
        )
    return findings
