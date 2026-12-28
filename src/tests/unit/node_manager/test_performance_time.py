"""节点性能遥测查询的时间范围与时区归一化测试。"""

from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from django.test import override_settings

from src.apps.node_manager.api.performance import get_performance_records
from src.apps.node_manager.services.performance_query import parse_performance_record_query


def test_performance_api_uses_default_utc_range() -> None:
    """验证未指定时间范围时性能接口默认查询最近 24 小时的 UTC 区间。"""
    fake_user = SimpleNamespace(id=1, pk=1)
    fake_node = SimpleNamespace(uuid="node-1")
    fake_request = SimpleNamespace(GET={"device": "_all"})

    with (
        patch("src.apps.node_manager.api.performance.get_user_id_from_request", return_value=1),
        patch("src.apps.node_manager.api.performance.get_user_by_id", return_value=fake_user),
        patch("src.apps.node_manager.api.performance.node_uuid_exists", return_value=True),
        patch("src.apps.node_manager.api.performance.get_node_by_uuid", return_value=fake_node),
        patch("src.apps.node_manager.api.performance.is_node_available_for_user", return_value=True),
        patch("src.apps.node_manager.api.performance.Node_BaseInfo.objects.filter") as base_filter,
        patch("src.apps.node_manager.api.performance.timezone.now", return_value=datetime(2026, 7, 14, 12, tzinfo=timezone.utc)),
        patch("src.apps.node_manager.api.performance.TDengineQuery.query_performance_record", new_callable=AsyncMock, return_value=[]) as query,
    ):
        base_filter.return_value.first.return_value = SimpleNamespace(processor_count=8, memory_total=1024)
        response = get_performance_records(fake_request, node_uuid="node-1")

    query.assert_awaited_once_with(
        node_uuid="node-1",
        start_time="2026-07-13T12:00:00+00:00",
        end_time="2026-07-14T12:00:00+00:00",
        device="_all",
        processor_count=8,
        memory_total=1024,
    )
    assert response.status_code == 200


@override_settings(TIME_ZONE="America/New_York")
def test_performance_query_normalizes_default_timezone_input_to_utc() -> None:
    """验证无时区标注的查询时间按站点时区解释后归一化为 UTC。"""
    query, errors = parse_performance_record_query({
        "device": "cpu",
        "start_time": "2026-07-14T08:00:00",
        "end_time": "2026-07-14T09:00:00",
    })
    assert errors == []
    assert query is not None
    assert query.start_time == "2026-07-14T12:00:00+00:00"
    assert query.end_time == "2026-07-14T13:00:00+00:00"
