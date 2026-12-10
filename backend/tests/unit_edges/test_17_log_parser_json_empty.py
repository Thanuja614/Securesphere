from app.engines.log_parser import parse_json_logs

def test_parse_empty_json_logs() -> None:
    assert parse_json_logs('[]') == []
