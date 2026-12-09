"""Multi-format security log parsers (JSON, CSV, Syslog, CEF) and ECS normalizer."""

from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any

from app.core.exceptions import ValidationError

SYSLOG_RE = re.compile(
    r"^(?:<(?P<pri>\d{1,3})>)?(?P<ts>[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}T\S+)\s+"
    r"(?P<host>\S+)\s+(?P<proc>[\w./-]+)(?:\[(?P<pid>\d+)\])?:\s*(?P<msg>.*)$"
)
CEF_HEADER_RE = re.compile(
    r"^CEF:(?P<ver>\d+)\|(?P<vendor>[^|]*)\|(?P<product>[^|]*)\|(?P<dev_ver>[^|]*)\|"
    r"(?P<sig_id>[^|]*)\|(?P<name>[^|]*)\|(?P<sev>[^|]*)\|(?P<ext>.*)$"
)
IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

SEVERITY_LEVELS = {"critical", "high", "medium", "low", "info"}


@dataclass(slots=True)
class NormalizedEvent:
    """Canonical ECS-style security event structure."""

    event_timestamp: datetime
    category: str
    event_action: str
    severity: str
    outcome: str
    message: str
    actor_username: str | None = None
    source_ip: str | None = None
    destination_ip: str | None = None
    destination_port: int | None = None
    protocol: str | None = None
    process_name: str | None = None
    hostname: str | None = None
    raw_payload: dict[str, Any] = field(default_factory=dict)
    tags: list[str] = field(default_factory=list)


def _parse_timestamp(raw: Any) -> datetime:
    if isinstance(raw, datetime):
        return raw if raw.tzinfo else raw.replace(tzinfo=UTC)
    if isinstance(raw, str) and raw.strip():
        txt = raw.strip().replace("Z", "+00:00")
        try:
            dt = datetime.fromisoformat(txt)
            return dt if dt.tzinfo else dt.replace(tzinfo=UTC)
        except ValueError:
            pass
    return datetime.now(UTC)


def _normalize_severity(raw: Any, message: str = "") -> str:
    if isinstance(raw, int) or (isinstance(raw, str) and raw.isdigit()):
        num = int(raw)
        if num >= 9:
            return "critical"
        if num >= 7:
            return "high"
        if num >= 4:
            return "medium"
        if num >= 2:
            return "low"
        return "info"
    val = str(raw or "").strip().lower()
    if val in SEVERITY_LEVELS:
        return val
    if val in {"warn", "warning"}:
        return "medium"
    if val in {"err", "error"}:
        return "high"
    lowered = message.lower()
    if any(k in lowered for k in ("privilege escalation", "sudo", "ransom", "exploit")):
        return "high"
    if any(k in lowered for k in ("failed password", "authentication failure", "denied", "unauthorized")):
        return "medium"
    return "info"


def _infer_category(action: str, message: str) -> str:
    combined = f"{action} {message}".lower()
    if any(k in combined for k in ("login", "auth", "sshd", "password", "sso", "mfa", "session")):
        return "authentication"
    if any(k in combined for k in ("firewall", "tcp", "udp", "dns", "connection", "port", "http")):
        return "network"
    if any(k in combined for k in ("exec", "process", "sudo", "powershell", "bash", "cmd")):
        return "process"
    if any(k in combined for k in ("malware", "yara", "virus", "quarantine", "hash")):
        return "malware"
    if any(k in combined for k in ("role", "permission", "policy", "user.")):
        return "iam"
    return "system"


def _normalize_dict_record(record: dict[str, Any]) -> NormalizedEvent:
    message = str(record.get("message") or record.get("msg") or json.dumps(record))
    action = str(record.get("event_action") or record.get("action") or record.get("event") or "observed")
    category = str(record.get("category") or _infer_category(action, message))
    severity = _normalize_severity(record.get("severity") or record.get("level"), message)
    outcome = str(record.get("outcome") or record.get("status") or "unknown").lower()
    if outcome not in {"success", "failure", "denied", "unknown"}:
        outcome = "failure" if "fail" in outcome else "success" if "ok" in outcome else "unknown"

    port_val = record.get("destination_port") or record.get("dst_port")
    dst_port = int(port_val) if port_val is not None and str(port_val).isdigit() else None

    return NormalizedEvent(
        event_timestamp=_parse_timestamp(record.get("timestamp") or record.get("event_timestamp")),
        category=category,
        event_action=action[:96],
        severity=severity,
        outcome=outcome,
        message=message,
        actor_username=record.get("actor_username") or record.get("user") or record.get("username"),
        source_ip=record.get("source_ip") or record.get("src_ip"),
        destination_ip=record.get("destination_ip") or record.get("dst_ip"),
        destination_port=dst_port,
        protocol=record.get("protocol"),
        process_name=record.get("process_name") or record.get("process"),
        hostname=record.get("hostname") or record.get("host"),
        raw_payload=record,
        tags=[str(t) for t in record.get("tags", [])] if isinstance(record.get("tags"), list) else [],
    )


def parse_json_logs(raw_text: str) -> list[NormalizedEvent]:
    """Parse JSON array, single JSON object, or NDJSON log lines."""
    stripped = raw_text.strip()
    if not stripped:
        return []
    try:
        loaded = json.loads(stripped)
        if isinstance(loaded, dict):
            return [_normalize_dict_record(loaded)]
        if isinstance(loaded, list):
            return [_normalize_dict_record(item) for item in loaded if isinstance(item, dict)]
    except json.JSONDecodeError:
        pass

    events: list[NormalizedEvent] = []
    for line in stripped.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError as exc:
            raise ValidationError("Invalid JSON/NDJSON log payload.") from exc
        if isinstance(obj, dict):
            events.append(_normalize_dict_record(obj))
    return events


def parse_csv_logs(raw_text: str) -> list[NormalizedEvent]:
    """Parse header-driven CSV security logs into normalized events."""
    reader = csv.DictReader(io.StringIO(raw_text.strip()))
    if not reader.fieldnames:
        raise ValidationError("CSV log payload must include a header row.")
    return [_normalize_dict_record(dict(row)) for row in reader]


def parse_syslog_logs(raw_text: str) -> list[NormalizedEvent]:
    """Parse RFC3164/RFC5424 syslog lines into normalized events."""
    events: list[NormalizedEvent] = []
    for line in raw_text.splitlines():
        text = line.strip()
        if not text:
            continue
        match = SYSLOG_RE.match(text)
        if not match:
            events.append(
                NormalizedEvent(
                    event_timestamp=datetime.now(UTC),
                    category=_infer_category("syslog", text),
                    event_action="syslog_line",
                    severity=_normalize_severity(None, text),
                    outcome="unknown",
                    message=text,
                    raw_payload={"raw": text},
                    tags=["syslog"],
                )
            )
            continue

        msg = match.group("msg")
        proc = match.group("proc")
        host = match.group("host")
        ips = IP_RE.findall(msg)
        outcome = "failure" if any(w in msg.lower() for w in ("failed", "invalid", "denied")) else "success"
        user_match = re.search(r"(?:for(?:\s+invalid\s+user)?|user[=\s]+)(\S+)", msg, re.IGNORECASE)

        events.append(
            NormalizedEvent(
                event_timestamp=_parse_timestamp(match.group("ts")),
                category=_infer_category(proc, msg),
                event_action=f"{proc}_event",
                severity=_normalize_severity(None, msg),
                outcome=outcome,
                message=msg,
                actor_username=user_match.group(1) if user_match else None,
                source_ip=ips[0] if ips else None,
                destination_ip=ips[1] if len(ips) > 1 else None,
                process_name=proc,
                hostname=host,
                raw_payload={"raw": text, "priority": match.group("pri")},
                tags=["syslog"],
            )
        )
    return events


def parse_cef_logs(raw_text: str) -> list[NormalizedEvent]:
    """Parse ArcSight Common Event Format (CEF) lines into normalized events."""
    events: list[NormalizedEvent] = []
    for line in raw_text.splitlines():
        text = line.strip()
        if not text:
            continue
        match = CEF_HEADER_RE.match(text)
        if not match:
            raise ValidationError("Invalid CEF log line format.", details={"line": text[:120]})
        ext_pairs: dict[str, str] = {}
        for token in re.findall(r"(\w+)=([^\s]+(?:\s+(?!\w+=)[^\s]+)*)", match.group("ext")):
            ext_pairs[token[0]] = token[1]
        name = match.group("name")
        sev = _normalize_severity(match.group("sev"), name)
        port_raw = ext_pairs.get("dpt")
        events.append(
            NormalizedEvent(
                event_timestamp=_parse_timestamp(ext_pairs.get("rt")),
                category=_infer_category(name, ext_pairs.get("msg", name)),
                event_action=name[:96],
                severity=sev,
                outcome=ext_pairs.get("outcome", "unknown").lower(),
                message=ext_pairs.get("msg", name),
                actor_username=ext_pairs.get("suser") or ext_pairs.get("duser"),
                source_ip=ext_pairs.get("src"),
                destination_ip=ext_pairs.get("dst"),
                destination_port=int(port_raw) if port_raw and port_raw.isdigit() else None,
                protocol=ext_pairs.get("proto"),
                hostname=ext_pairs.get("dhost") or ext_pairs.get("dvchost"),
                raw_payload={"raw": text, "vendor": match.group("vendor"), "ext": ext_pairs},
                tags=["cef"],
            )
        )
    return events


def parse_logs_by_format(log_format: str, raw_payload: str) -> list[NormalizedEvent]:
    """Dispatch raw log text to the appropriate format parser."""
    fmt = log_format.strip().lower()
    if fmt == "json":
        return parse_json_logs(raw_payload)
    if fmt == "csv":
        return parse_csv_logs(raw_payload)
    if fmt == "syslog":
        return parse_syslog_logs(raw_payload)
    if fmt == "cef":
        return parse_cef_logs(raw_payload)
    raise ValidationError("Unsupported log ingestion format.", details={"format": log_format})
