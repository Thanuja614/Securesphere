from app.engines.posture_engine import compute_security_posture

def test_baseline_security_posture() -> None:
    res = compute_security_posture(critical_open_vulns=0, high_open_vulns=0, open_incidents=0, open_critical_alerts=0, mfa_adoption_percent=100.0, total_assets=0, quarantined_assets=0)
    assert 0.0 <= res.overall_score <= 100.0
