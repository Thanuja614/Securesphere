from app.engines.sigma_engine import evaluate_sigma_rule_against_events

def test_evaluate_sigma_no_events() -> None:
    assert evaluate_sigma_rule_against_events(rule_id='r1', rule_name='Test', severity='low', detection_logic={'selection': {'event_type': 'login'}}, events=[]) == []
