from app.engines.correlation_engine import correlate_security_signals

def test_correlate_empty_signals() -> None:
    assert correlate_security_signals(events=[], anomalies=[], flows=[]) == []
