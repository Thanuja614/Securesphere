from app.engines.recommendation_engine import generate_defensive_recommendations

def test_recommendations_healthy_baseline() -> None:
    recs = generate_defensive_recommendations(critical_open_vulns=0, privileged_without_mfa=0, active_anomalies=0, anomalous_flows=0)
    assert isinstance(recs, list)
