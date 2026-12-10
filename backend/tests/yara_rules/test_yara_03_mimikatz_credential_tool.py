"""Static YARA signature verification for Mimikatz_Credential_Dumper."""

from __future__ import annotations

from pathlib import Path

from app.engines.static_file_analyzer import evaluate_yara_rule, validate_yara_rule_syntax

YARA_FILE = Path(__file__).resolve().parents[3] / "infrastructure/rules/yara/yara_03_mimikatz_credential_tool.yar"


def test_03_mimikatz_credential_tool_yara_matches_sample_bytes() -> None:
    rule_text = YARA_FILE.read_text(encoding="utf-8")
    validate_yara_rule_syntax(rule_text)

    malicious_blob = b"header-pad sekurlsa::logonpasswords trailer"
    benign_blob = b"clean signed application telemetry binary"

    assert evaluate_yara_rule("Mimikatz_Credential_Dumper", rule_text, malicious_blob) is True
    assert evaluate_yara_rule("Mimikatz_Credential_Dumper", rule_text, benign_blob) is False
