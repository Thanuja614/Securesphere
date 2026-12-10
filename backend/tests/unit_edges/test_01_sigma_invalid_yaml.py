import pytest
from app.core.exceptions import ValidationError
from app.engines.sigma_engine import parse_sigma_yaml

def test_parse_sigma_yaml_rejects_missing_detection() -> None:
    with pytest.raises(ValidationError):
        parse_sigma_yaml('title: Missing Detection Only')
