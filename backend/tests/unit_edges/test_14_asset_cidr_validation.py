from app.engines.asset_scope import validate_cidr_list

def test_validate_cidr_list() -> None:
    res = validate_cidr_list(['10.0.0.0/8'])
    assert '10.0.0.0/8' in res
