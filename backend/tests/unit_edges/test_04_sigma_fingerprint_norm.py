from app.engines.sigma_engine import compute_alert_fingerprint

def test_fingerprint_normalization() -> None:
    assert compute_alert_fingerprint('R1', ' 10.0.0.1 ') == compute_alert_fingerprint('r1', '10.0.0.1')
