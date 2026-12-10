from app.engines.dlp_secrets_scanner import scan_text_for_dlp_and_secrets

def test_dlp_masks_aws_key() -> None:
    findings = scan_text_for_dlp_and_secrets('AKIAIOSFODNN7EXAMPLE')
    assert len(findings) >= 1
    assert 'AKIAIOSFODNN7EXAMPLE' not in findings[0].redacted_excerpt
