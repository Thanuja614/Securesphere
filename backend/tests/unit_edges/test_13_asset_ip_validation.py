from app.engines.asset_scope import validate_ip_address

def test_validate_ip_address() -> None:
    assert validate_ip_address('192.0.2.10') == '192.0.2.10'
