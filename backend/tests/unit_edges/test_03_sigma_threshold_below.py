from app.engines.sigma_engine import evaluate_sigma_rule_against_events

def test_threshold_not_reached() -> None:
    events = [{'id': '1', 'source_ip': '1.2.3.4', 'event_type': 'fail'}]
    res = evaluate_sigma_rule_against_events(rule_id='r2', rule_name='Brute', severity='high', detection_logic={'selection': {'event_type': 'fail'}, 'threshold': 5, 'group_by': 'source_ip'}, events=events)
    assert res == []
