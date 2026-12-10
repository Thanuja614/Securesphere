from app.engines.recommendation_engine import forecast_risk_trajectory

def test_forecast_risk_horizon() -> None:
    pts = forecast_risk_trajectory(current_posture_score=72.0, open_critical_vulns=2, open_incidents=1, pending_recommendations_reduction=10.0)
    assert isinstance(pts, (list, dict))
