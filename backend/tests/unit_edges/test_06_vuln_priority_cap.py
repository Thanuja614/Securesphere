from app.engines.vulnerability_engine import compute_vulnerability_priority

def test_priority_score_capped() -> None:
    score = compute_vulnerability_priority(cvss_v3_score=10.0, exploit_available=True, asset_criticality=100, asset_exposure='internet')
    assert score == 100.0
