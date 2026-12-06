import asyncio
from datetime import datetime, timezone
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from django.test import override_settings


def _consumer() -> SimpleNamespace:
    return SimpleNamespace(
        _node_control__node_uuid='node-1',
        _node_control__node_base_info=SimpleNamespace(processor_count=8, memory_total=1024),
        send_action=AsyncMock(),
    )


def test_performance_load_action_uses_default_utc_range() -> None:
    from src.apps.node_manager.control.performance import load_performance_record_action

    consumer = _consumer()
    with (
        patch('src.apps.node_manager.control.performance.timezone.now', return_value=datetime(2026, 7, 14, 12, tzinfo=timezone.utc)),
        patch('src.apps.node_manager.control.performance.TDengineQuery.query_performance_record', new_callable=AsyncMock, return_value=[]) as query,
    ):
        asyncio.run(load_performance_record_action(consumer, {}))

    query.assert_awaited_once_with(
        node_uuid='node-1',
        start_time='2026-07-13T12:00:00+00:00',
        end_time='2026-07-14T12:00:00+00:00',
        device='_all',
        processor_count=8,
        memory_total=1024,
    )
    assert consumer.send_action.await_args.args[1]['start_time'] == '2026-07-13T12:00:00+00:00'


@override_settings(TIME_ZONE='America/New_York')
def test_performance_query_normalizes_default_timezone_input_to_utc() -> None:
    from src.apps.node_manager.control.performance import get_performance_record

    consumer = _consumer()
    with patch('src.apps.node_manager.control.performance.TDengineQuery.query_performance_record', new_callable=AsyncMock, return_value=[]) as query:
        asyncio.run(get_performance_record(consumer, {
            'device': 'cpu',
            'start_time': '2026-07-14T08:00:00',
            'end_time': '2026-07-14T09:00:00',
        }))

    assert query.await_args.kwargs['start_time'] == '2026-07-14T12:00:00+00:00'
    assert query.await_args.kwargs['end_time'] == '2026-07-14T13:00:00+00:00'
    assert consumer.send_action.await_args.args[1]['start_time'] == '2026-07-14T12:00:00+00:00'
