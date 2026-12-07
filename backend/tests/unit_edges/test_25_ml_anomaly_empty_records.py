from app.engines.ml_anomaly_engine import detect_authentication_anomalies

def test_auth_anomaly_empty() -> None:
    assert detect_authentication_anomalies([]) == []
