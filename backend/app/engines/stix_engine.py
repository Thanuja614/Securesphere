"""STIX 2.1 bundle parser/exporter and threat indicator reliability/freshness scorer."""

from __future__ import annotations

import re
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from app.core.exceptions import ValidationError

STIX_PATTERN_RE = re.compile(
    r"\[\s*(?P<obj>ipv4-addr|domain-name|url|file:hashes\.'SHA-256'|file:hashes\.MD5):value\s*=\s*'(?P<val>[^']+)'\s*\]"
    r"|\[\s*file:hashes\.'(?P<alg>SHA-256|MD5)'\s*=\s*'(?P<hash>[^']+)'\s*\]"
)


@dataclass(slots=True)
class ParsedStixIndicator:
    stix_id: str
    indicator_type: str
    value: str
    threat_type: str
    confidence: int
    description: str
    labels: list[str]
    valid_from: datetime
    expires_at: datetime | None


def _parse_iso(raw: str | None) -> datetime | None:
    if not raw:
        return None
    try:
        dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
        return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
    except ValueError:
        return None


def _extract_stix_pattern(pattern: str) -> tuple[str, str] | None:
    match = STIX_PATTERN_RE.search(pattern.strip())
    if not match:
        return None
    if match.group("alg"):
        alg = match.group("alg").lower().replace("-", "")
        return alg, match.group("hash").strip().lower()
    obj = match.group("obj")
    val = match.group("val").strip()
    mapping = {
        "ipv4-addr": "ipv4",
        "domain-name": "domain",
        "url": "url",
    }
    ind_type = mapping.get(obj, "domain")
    return ind_type, val.lower() if ind_type in {"domain", "ipv4"} else val


def parse_stix_bundle(bundle: dict[str, Any]) -> tuple[list[ParsedStixIndicator], list[tuple[str, str, str]]]:
    """Parse a STIX 2.1 bundle dict into indicators and `(source_stix, target_stix, rel_type)` edges."""
    if bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
        raise ValidationError("Invalid STIX 2.1 bundle payload: expected type='bundle' and 'objects' list.")

    indicators: list[ParsedStixIndicator] = []
    relationships: list[tuple[str, str, str]] = []

    for obj in bundle["objects"]:
        if not isinstance(obj, dict):
            continue
        obj_type = obj.get("type")
        if obj_type == "indicator":
            extracted = _extract_stix_pattern(str(obj.get("pattern") or ""))
            if not extracted:
                continue
            ind_type, val = extracted
            labels = [str(lb) for lb in obj.get("labels", [])] if isinstance(obj.get("labels"), list) else []
            indicators.append(
                ParsedStixIndicator(
                    stix_id=str(obj.get("id") or f"indicator--{uuid.uuid4()}"),
                    indicator_type=ind_type,
                    value=val,
                    threat_type=labels[0] if labels else "malware",
                    confidence=max(0, min(100, int(obj.get("confidence", 75)))),
                    description=str(obj.get("description") or obj.get("name") or ""),
                    labels=labels,
                    valid_from=_parse_iso(obj.get("valid_from")) or datetime.now(UTC),
                    expires_at=_parse_iso(obj.get("valid_until")),
                )
            )
        elif obj_type == "relationship":
            src = str(obj.get("source_ref") or "")
            tgt = str(obj.get("target_ref") or "")
            rel = str(obj.get("relationship_type") or "related-to")
            if src and tgt:
                relationships.append((src, tgt, rel))

    return indicators, relationships


def export_stix_bundle(indicators: list[dict[str, Any]]) -> dict[str, Any]:
    """Serialize ThreatIndicator dicts into a valid STIX 2.1 bundle."""
    stix_objects: list[dict[str, Any]] = []
    pattern_map = {
        "ipv4": lambda v: f"[ipv4-addr:value = '{v}']",
        "domain": lambda v: f"[domain-name:value = '{v}']",
        "url": lambda v: f"[url:value = '{v}']",
        "sha256": lambda v: f"[file:hashes.'SHA-256' = '{v}']",
        "md5": lambda v: f"[file:hashes.MD5 = '{v}']",
    }

    for ind in indicators:
        builder = pattern_map.get(ind["indicator_type"], pattern_map["domain"])
        stix_objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": ind.get("stix_id") or f"indicator--{ind['id']}",
                "pattern": builder(ind["value"]),
                "pattern_type": "stix",
                "valid_from": ind["valid_from"],
                "labels": [ind["threat_type"], *ind.get("tags", [])],
                "confidence": ind["confidence_score"],
                "description": ind.get("description", ""),
            }
        )

    return {
        "type": "bundle",
        "id": f"bundle--{uuid.uuid4()}",
        "objects": stix_objects,
    }


def compute_indicator_age_days(valid_from: datetime) -> int:
    """Return non-negative age in days since indicator validity start."""
    vf = valid_from if valid_from.tzinfo else valid_from.replace(tzinfo=UTC)
    return max(0, (datetime.now(UTC) - vf).days)
