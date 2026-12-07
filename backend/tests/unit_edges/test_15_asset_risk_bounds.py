from app.engines.asset_scope import compute_asset_risk_score

def test_asset_risk_score_bounds() -> None:
    score = compute_asset_risk_score(criticality_score=90, exposure='internet', device_class='server', software_count=12)
    assert 0.0 <= score <= 100.0
