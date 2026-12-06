import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from src.apps.node_manager.protocol import (
    TASK_PROCESS_OUTPUT,
    TASK_PROCESS_START,
    TASK_PROCESS_STOP,
)
from src.apps.node_manager.protocol.schemas import parse_task_process_payload


TASK_UUID = "11111111-1111-1111-1111-111111111111"
PROCESS_MARK = "22222222-2222-2222-2222-222222222222"


def _payload(**extra) -> dict:
    return {
        "uuid": TASK_UUID,
        "mark": PROCESS_MARK,
        "timestamp": 1735689600,
        **extra,
    }


def test_task_process_schema_rejects_unknown_fields_and_invalid_timestamps():
    _, unknown_errors = parse_task_process_payload(
        _payload(unexpected=True),
        TASK_PROCESS_START,
    )
    _, timestamp_errors = parse_task_process_payload(
        _payload(timestamp=float("inf")),
        TASK_PROCESS_START,
    )
    _, uuid_errors = parse_task_process_payload(
        _payload(uuid="not-a-uuid"),
        TASK_PROCESS_START,
    )

    assert "payload 包含未知字段: unexpected" in unknown_errors
    assert "timestamp 必须是有限数字" in timestamp_errors
    assert "uuid 必须是 UUID" in uuid_errors


def test_task_process_stop_accepts_interrupted_semantics():
    payload, errors = parse_task_process_payload(
        _payload(code=-1, error="node disconnected", interrupted=True),
        TASK_PROCESS_STOP,
    )

    assert errors == []
    assert payload is not None
    assert payload.to_data()["interrupted"] is True


def test_invalid_task_start_does_not_update_cache_or_call_service():
    from src.apps.node_manager.node_client.commands import task_process_start

    task_service = SimpleNamespace(handle_process_start=AsyncMock())
    consumer = SimpleNamespace(
        _node_client__node_uuid="node-1",
        _node_client__session=SimpleNamespace(task=task_service),
    )
    with patch("src.apps.node_manager.node_client.commands.screenUtil.task_runtime") as task_runtime:
        asyncio.run(task_process_start(consumer, _payload(timestamp="not-a-number")))

    task_runtime.assert_not_called()
    task_service.handle_process_start.assert_not_awaited()


def test_valid_task_output_normalizes_timestamp_before_cache_and_service():
    from src.apps.node_manager.node_client.commands import task_process_output

    task_service = SimpleNamespace(handle_process_output=AsyncMock())
    consumer = SimpleNamespace(
        _node_client__node_uuid="node-1",
        _node_client__session=SimpleNamespace(task=task_service),
    )
    with patch("src.apps.node_manager.node_client.commands.screenUtil.task_runtime") as task_runtime:
        asyncio.run(task_process_output(consumer, _payload(line="done")))

    task_runtime.assert_called_once_with("node-1", 1735689600.0)
    task_service.handle_process_output.assert_awaited_once_with({
        "uuid": TASK_UUID,
        "mark": PROCESS_MARK,
        "timestamp": 1735689600.0,
        "line": "done",
    })
