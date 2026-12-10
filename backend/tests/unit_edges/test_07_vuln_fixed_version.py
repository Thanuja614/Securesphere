from app.engines.vulnerability_engine import software_matches_vulnerability

def test_fixed_version_no_match() -> None:
    assert software_matches_vulnerability(software_product='openssl', software_version='3.0.14', cve_product='openssl', cve_version_prefix='3.0.', fixed_version='3.0.14') is False
