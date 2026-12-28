"""验证插件 SDK 日期时间解析的时区归一化行为。"""

from datetime import datetime, timezone
from unittest.mock import patch
from zoneinfo import ZoneInfo

from src.plugin_sdk.time import parse_datetime_value


def test_parse_datetime_value_interprets_naive_iso_as_system_timezone():
    """验证无时区 ISO 字符串按系统时区解释。"""
    with patch("src.plugin_sdk.time.system_time_zone", return_value=ZoneInfo("Asia/Shanghai")):
        parsed = parse_datetime_value("2025-01-01T08:00:00")

    assert parsed == datetime(2025, 1, 1, 8, 0, tzinfo=ZoneInfo("Asia/Shanghai"))


def test_parse_datetime_value_preserves_explicit_utc_offset():
    """验证带显式 UTC 偏移的时间字符串保持原偏移不变。"""
    parsed = parse_datetime_value("2025-01-01T00:00:00Z")

    assert parsed == datetime(2025, 1, 1, 0, 0, tzinfo=timezone.utc)

