from app.engines.vulnerability_engine import cvss_to_severity

def test_cvss_boundaries() -> None:
    assert cvss_to_severity(9.0) == 'critical'
    assert cvss_to_severity(7.0) == 'high'
    assert cvss_to_severity(4.0) == 'medium'
    assert cvss_to_severity(0.1) == 'low'
    assert cvss_to_severity(0.0) == 'info'
