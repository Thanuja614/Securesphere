from app.engines.stix_engine import export_stix_bundle

def test_export_empty_stix_bundle() -> None:
    bundle = export_stix_bundle([])
    assert bundle['type'] == 'bundle'
    assert bundle['objects'] == []
