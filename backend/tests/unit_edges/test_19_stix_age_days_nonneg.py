from datetime import datetime, timezone
from app.engines.stix_engine import compute_indicator_age_days

def test_indicator_age_nonnegative() -> None:
    now = datetime.now(timezone.utc)
    assert compute_indicator_age_days(now) >= 0
