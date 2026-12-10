"""Static YARA signature verification for ELF_DevTcp_ReverseShell."""

from __future__ import annotations

from pathlib import Path

from app.engines.static_file_analyzer import evaluate_yara_rule, validate_yara_rule_syntax

YARA_FILE = Path(__file__).resolve().parents[3] / "infrastructure/rules/yara/yara_05_elf_reverse_shell.yar"


def test_05_elf_reverse_shell_yara_matches_sample_bytes() -> None:
    rule_text = YARA_FILE.read_text(encoding="utf-8")
    validate_yara_rule_syntax(rule_text)

    malicious_blob = b"header-pad /dev/tcp/ trailer"
    benign_blob = b"clean signed application telemetry binary"

    assert evaluate_yara_rule("ELF_DevTcp_ReverseShell", rule_text, malicious_blob) is True
    assert evaluate_yara_rule("ELF_DevTcp_ReverseShell", rule_text, benign_blob) is False
