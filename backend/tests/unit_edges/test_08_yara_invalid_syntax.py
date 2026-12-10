import pytest
from app.core.exceptions import ValidationError
from app.engines.static_file_analyzer import validate_yara_rule_syntax

def test_yara_missing_condition_raises() -> None:
    with pytest.raises(ValidationError):
        validate_yara_rule_syntax('rule Bad { strings: $a = "x" }')
