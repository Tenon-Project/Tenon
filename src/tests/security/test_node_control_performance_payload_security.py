import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch


def test_performance_query_rejects_unknown_fields_and_invalid_device() -> None:
    from src.apps.node_manager.control.performance import get_performance_record

    consumer = SimpleNamespace(
        _node_control__node_uuid='node-1',
        _node_control__node_base_info=SimpleNamespace(processor_count=8, memory_total=1024),
        send_action=AsyncMock(),
    )
    payload = {
        'device': 'arbitrary_table',
        'start_time': '2026-07-14T08:00:00Z',
        'end_time': '2026-07-14T09:00:00Z',
        'unexpected': True,
    }

    with patch('src.apps.node_manager.control.performance.TDengineQuery.query_performance_record', new_callable=AsyncMock) as query:
        asyncio.run(get_performance_record(consumer, payload))

    query.assert_not_awaited()
    consumer.send_action.assert_not_awaited()
