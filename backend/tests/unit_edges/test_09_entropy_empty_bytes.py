from app.engines.static_file_analyzer import byte_entropy

def test_empty_byte_entropy() -> None:
    assert byte_entropy(b'') == 0.0
