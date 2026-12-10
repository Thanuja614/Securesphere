"""Static YARA signature verification for PowerShell_IEX_DownloadString."""

from __future__ import annotations

from pathlib import Path

from app.engines.static_file_analyzer import evaluate_yara_rule, validate_yara_rule_syntax

YARA_FILE = Path(__file__).resolve().parents[3] / "infrastructure/rules/yara/yara_04_powershell_iex_stager.yar"


def test_04_powershell_iex_stager_yara_matches_sample_bytes() -> None:
    rule_text = YARA_FILE.read_text(encoding="utf-8")
    validate_yara_rule_syntax(rule_text)

    malicious_blob = b"header-pad Invoke-Expression trailer"
    benign_blob = b"clean signed application telemetry binary"

    assert evaluate_yara_rule("PowerShell_IEX_DownloadString", rule_text, malicious_blob) is True
    assert evaluate_yara_rule("PowerShell_IEX_DownloadString", rule_text, benign_blob) is False
