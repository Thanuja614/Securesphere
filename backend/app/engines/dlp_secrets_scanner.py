"""Defensive DLP PII/Secret scanner (masks findings) and Cloud/Container posture evaluator."""

from __future__ import annotations

import re
from dataclasses import dataclass

SECRET_PATTERNS: list[tuple[str, str, re.Pattern[str]]] = [
    ("aws_access_key", "critical", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("private_key_header", "critical", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("github_token", "critical", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{24,}\b")),
    (
        "jwt_bearer_token",
        "high",
        re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b"),
    ),
    ("us_ssn_pattern", "high", re.compile(r"\b\d{3}-\d{2}-\d{4}\b")),
]


@dataclass(slots=True)
class RedactedFinding:
    finding_type: str
    severity: str
    redacted_excerpt: str


def _mask_secret(raw: str) -> str:
    if len(raw) <= 8:
        return "***REDACTED***"
    return f"{raw[:4]}...{raw[-4:]}"


def scan_text_for_dlp_and_secrets(text: str) -> list[RedactedFinding]:
    """Scan authorized internal text for exposed secrets or PII, always redacting matches."""
    findings: list[RedactedFinding] = []
    for finding_type, severity, pattern in SECRET_PATTERNS:
        for match in pattern.finditer(text):
            findings.append(
                RedactedFinding(
                    finding_type=finding_type,
                    severity=severity,
                    redacted_excerpt=_mask_secret(match.group(0)),
                )
            )
    return findings


def evaluate_cloud_container_posture(
    *,
    is_public: bool,
    encryption_enabled: bool,
    privileged_container: bool,
) -> tuple[str, list[str]]:
    """Evaluate cloud storage/compute or container security posture."""
    findings: list[str] = []
    if is_public:
        findings.append("Public internet exposure enabled on cloud resource")
    if not encryption_enabled:
        findings.append("Encryption at rest is disabled")
    if privileged_container:
        findings.append("Container runs in privileged root mode")
    status = "non_compliant" if findings else "compliant"
    return status, findings
