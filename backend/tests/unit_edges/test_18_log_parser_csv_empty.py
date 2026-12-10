from app.engines.log_parser import parse_csv_logs

def test_parse_header_only_csv() -> None:
    assert parse_csv_logs('timestamp,message,severity\n') == []
