from datetime import datetime, timezone
from unittest.mock import patch
from zoneinfo import ZoneInfo

from src.plugin_sdk.time import parse_datetime_value


def test_parse_datetime_value_interprets_naive_iso_as_system_timezone():
    with patch("src.plugin_sdk.time.system_time_zone", return_value=ZoneInfo("Asia/Shanghai")):
        parsed = parse_datetime_value("2025-01-01T08:00:00")

    assert parsed == datetime(2025, 1, 1, 8, 0, tzinfo=ZoneInfo("Asia/Shanghai"))


def test_parse_datetime_value_preserves_explicit_utc_offset():
    parsed = parse_datetime_value("2025-01-01T00:00:00Z")

    assert parsed == datetime(2025, 1, 1, 0, 0, tzinfo=timezone.utc)

