"""Safe static-only file analysis and YARA-compatible pattern matcher (never executes files)."""

from __future__ import annotations

import hashlib
import math
import re
from collections import Counter
from dataclasses import dataclass

from app.core.exceptions import ValidationError

MAGIC_SIGNATURES: list[tuple[bytes, str]] = [
    (b"MZ", "PE/Windows Executable"),
    (b"\x7fELF", "ELF Binary"),
    (b"%PDF-", "PDF Document"),
    (b"PK\x03\x04", "ZIP/OOXML Archive"),
    (b"\xca\xfe\xba\xbe", "Mach-O Universal Binary"),
    (b"#!", "Script (Shebang)"),
]

SUSPICIOUS_PATTERNS: list[tuple[bytes, str]] = [
    (b"powershell -enc", "Encoded PowerShell command indicator"),
    (b"VirtualAlloc", "Windows memory allocation API reference"),
    (b"CreateRemoteThread", "Remote thread injection API reference"),
    (b"/bin/sh -i", "Interactive reverse shell string"),
    (b"FromBase64String", "Base64 payload decoding routine"),
]

YARA_STR_RE = re.compile(r"\$\w+\s*=\s*\"([^\"]+)\"")
YARA_HEX_RE = re.compile(r"\$\w+\s*=\s*\{([0-9A-Fa-f\s]+)\}")
YARA_COND_RE = re.compile(r"condition:\s*(.+?)\}", re.DOTALL | re.IGNORECASE)


@dataclass(slots=True)
class StaticAnalysisResult:
    md5_hash: str
    sha256_hash: str
    file_type: str
    entropy: float
    indicators: list[str]
    matched_yara_rules: list[str]
    risk_score: float
    verdict: str
    quarantine_recommended: bool


def identify_file_type(content: bytes) -> str:
    """Identify file format from leading magic bytes without executing the payload."""
    for sig, label in MAGIC_SIGNATURES:
        if content.startswith(sig):
            return label
    if all(32 <= b <= 126 or b in (9, 10, 13) for b in content[:256]):
        return "Plain Text / Script"
    return "Binary Blob"


def byte_entropy(content: bytes) -> float:
    """Compute Shannon byte entropy (0.0-8.0) to detect packed or encrypted sections."""
    if not content:
        return 0.0
    counts = Counter(content)
    total = len(content)
    return round(-sum((c / total) * math.log2(c / total) for c in counts.values()), 3)


def validate_yara_rule_syntax(rule_text: str) -> None:
    """Validate structural YARA rule blocks (`rule`, `strings`, `condition`)."""
    lowered = rule_text.lower()
    if "rule " not in lowered or "condition:" not in lowered:
        raise ValidationError("YARA rule must contain a 'rule' declaration and 'condition:' block.")


def evaluate_yara_rule(rule_name: str, rule_text: str, content: bytes) -> bool:
    """Evaluate string and hex patterns in a YARA rule safely against raw bytes."""
    validate_yara_rule_syntax(rule_text)
    patterns: list[bytes] = [s.encode("utf-8", errors="ignore") for s in YARA_STR_RE.findall(rule_text)]
    for hex_str in YARA_HEX_RE.findall(rule_text):
        cleaned = re.sub(r"\s+", "", hex_str)
        if len(cleaned) % 2 == 0 and cleaned:
            patterns.append(bytes.fromhex(cleaned))

    if not patterns:
        return False

    hits = [pat in content for pat in patterns]
    cond_match = YARA_COND_RE.search(rule_text)
    cond = cond_match.group(1).strip().lower() if cond_match else "any of them"
    if "all of them" in cond:
        return all(hits)
    return any(hits)


def analyze_file_static(
    *,
    content: bytes,
    yara_rules: list[tuple[str, str]],
    known_malicious_hash: bool = False,
) -> StaticAnalysisResult:
    """Run static-only hashing, magic-byte inspection, entropy, and YARA scans."""
    # Non-security cryptographic digest only used as industry-standard threat-intel IOC key (MD5)
    md5_hex = hashlib.md5(content, usedforsecurity=False).hexdigest()  # nosec B324
    sha256_hex = hashlib.sha256(content).hexdigest()
    ftype = identify_file_type(content)
    ent = byte_entropy(content)

    indicators: list[str] = []
    risk = 0.0

    if ent >= 7.2:
        indicators.append(f"High Shannon entropy ({ent}/8.0) suggesting packing or encryption")
        risk += 28.0

    lowered = content.lower()
    for sig, description in SUSPICIOUS_PATTERNS:
        if sig.lower() in lowered:
            indicators.append(description)
            risk += 22.0

    matched_rules: list[str] = []
    for r_name, r_text in yara_rules:
        if evaluate_yara_rule(r_name, r_text, content):
            matched_rules.append(r_name)
            risk += 45.0

    if known_malicious_hash:
        indicators.append("SHA-256 or MD5 matched active threat intelligence IOC")
        risk += 60.0

    risk = round(min(100.0, risk), 2)
    if risk >= 60.0:
        verdict = "malicious"
    elif risk >= 25.0:
        verdict = "suspicious"
    else:
        verdict = "clean"

    return StaticAnalysisResult(
        md5_hash=md5_hex,
        sha256_hash=sha256_hex,
        file_type=ftype,
        entropy=ent,
        indicators=indicators,
        matched_yara_rules=matched_rules,
        risk_score=risk,
        verdict=verdict,
        quarantine_recommended=verdict in {"malicious", "suspicious"},
    )
