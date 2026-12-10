from app.engines.network_analyzer import shannon_entropy

def test_empty_label_entropy() -> None:
    assert shannon_entropy('') == 0.0
