"""节点性能查询 payload 安全测试：未知字段与非法设备名必须被拒绝。"""

from src.apps.node_manager.services.performance_query import parse_performance_record_query


def test_performance_query_rejects_unknown_fields_and_invalid_device() -> None:
    """含未知字段与任意表名的性能查询 payload 解析失败。"""
    payload = {
        'device': 'arbitrary_table',
        'start_time': '2026-07-14T08:00:00Z',
        'end_time': '2026-07-14T09:00:00Z',
        'unexpected': True,
    }

    query, errors = parse_performance_record_query(payload)

    assert query is None
    assert errors
