"""datetime 工具函数的单元测试。"""

from datetime import datetime, timezone as utc
from zoneinfo import ZoneInfo

from django.test import override_settings


@override_settings(USE_TZ=True, TIME_ZONE='Asia/Shanghai')
def test_parse_datetime_as_aware_preserves_offset_and_interprets_naive_input_locally():
    """验证带偏移的输入保留原偏移，无偏移的输入按本地时区解释。"""
    from src.util.datetime_utils import parse_datetime_as_aware

    assert parse_datetime_as_aware('2024-01-01T00:00:00Z') == datetime(
        2024,
        1,
        1,
        0,
        0,
        tzinfo=utc.utc,
    )
    assert parse_datetime_as_aware('2024-01-01T08:00:00') == datetime(
        2024,
        1,
        1,
        8,
        0,
        tzinfo=ZoneInfo('Asia/Shanghai'),
    )
