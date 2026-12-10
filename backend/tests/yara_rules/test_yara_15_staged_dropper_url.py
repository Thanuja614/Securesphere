"""Static YARA signature verification for MultiStage_Dropper_Payload."""

from __future__ import annotations

from pathlib import Path

from app.engines.static_file_analyzer import evaluate_yara_rule, validate_yara_rule_syntax

YARA_FILE = Path(__file__).resolve().parents[3] / "infrastructure/rules/yara/yara_15_staged_dropper_url.yar"


def test_15_staged_dropper_url_yara_matches_sample_bytes() -> None:
    rule_text = YARA_FILE.read_text(encoding="utf-8")
    validate_yara_rule_syntax(rule_text)

    malicious_blob = b"header-pad curl -fsSL trailer"
    benign_blob = b"clean signed application telemetry binary"

    assert evaluate_yara_rule("MultiStage_Dropper_Payload", rule_text, malicious_blob) is True
    assert evaluate_yara_rule("MultiStage_Dropper_Payload", rule_text, benign_blob) is False
