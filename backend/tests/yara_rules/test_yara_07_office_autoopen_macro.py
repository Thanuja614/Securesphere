"""Static YARA signature verification for Office_VBA_AutoOpen_Shell."""

from __future__ import annotations

from pathlib import Path

from app.engines.static_file_analyzer import evaluate_yara_rule, validate_yara_rule_syntax

YARA_FILE = Path(__file__).resolve().parents[3] / "infrastructure/rules/yara/yara_07_office_autoopen_macro.yar"


def test_07_office_autoopen_macro_yara_matches_sample_bytes() -> None:
    rule_text = YARA_FILE.read_text(encoding="utf-8")
    validate_yara_rule_syntax(rule_text)

    malicious_blob = b"header-pad AutoOpen trailer"
    benign_blob = b"clean signed application telemetry binary"

    assert evaluate_yara_rule("Office_VBA_AutoOpen_Shell", rule_text, malicious_blob) is True
    assert evaluate_yara_rule("Office_VBA_AutoOpen_Shell", rule_text, benign_blob) is False
