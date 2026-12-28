"""验证 TDengine 查询层时间戳解析与输出的时区边界。"""

from src.apps.tdengine.query import _ms_to_datetime, _parse_to_ms as parse_node_ms


def test_tdengine_queries_accept_explicit_utc_iso_timestamp():
    """显式 UTC ISO 时间戳被解析为对应毫秒值。"""
    value = "2026-07-14T00:00:00.000Z"
    expected = 1_783_987_200_000

    assert parse_node_ms(value) == expected


def test_tdengine_node_query_returns_offset_bearing_timestamps():
    """毫秒值转回的 ISO 字符串携带显式时区偏移。"""
    assert _ms_to_datetime(1_783_987_200_000) == "2026-07-14T00:00:00+00:00"
