from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from src.apps.node_manager.services.maintenance_schemas import parse_task_process_payload
from src.apps.node_manager.workers.gateway_async_handlers import _on_task_process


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
        "task:process_start",
    )
    _, timestamp_errors = parse_task_process_payload(
        _payload(timestamp=float("inf")),
        "task:process_start",
    )
    _, uuid_errors = parse_task_process_payload(
        _payload(uuid="not-a-uuid"),
        "task:process_start",
    )

    assert "payload 包含未知字段: unexpected" in unknown_errors
    assert "timestamp 必须是有限数字" in timestamp_errors
    assert "uuid 必须是 UUID" in uuid_errors


def test_task_process_stop_accepts_interrupted_semantics():
    payload, errors = parse_task_process_payload(
        _payload(code=-1, error="node disconnected", interrupted=True),
        "task:process_stop",
    )

    assert errors == []
    assert payload is not None
    assert payload.to_data()["interrupted"] is True


def test_invalid_task_start_does_not_update_cache_or_call_service():
    with (
        patch("src.apps.screen.utils.screenUtil.task_runtime") as task_runtime,
        patch("src.apps.group.group_task.utils.GroupTaskResultUtil.GroupTaskResultUtil.handle_task_start", new=AsyncMock()) as handle_start,
    ):
        _on_task_process("node-1", _payload(kind="start", timestamp="not-a-number"))

    task_runtime.assert_not_called()
    handle_start.assert_not_awaited()


def test_valid_task_start_normalizes_timestamp_before_cache_and_service():
    with (
        patch("src.apps.screen.utils.screenUtil.task_runtime") as task_runtime,
        patch("src.apps.group.group_task.utils.GroupTaskResultUtil.GroupTaskResultUtil.handle_task_start", new=AsyncMock()) as handle_start,
    ):
        _on_task_process("node-1", _payload(kind="start"))

    task_runtime.assert_called_once_with("node-1", 1735689600.0)
    handle_start.assert_awaited_once_with({
        "uuid": TASK_UUID,
        "mark": PROCESS_MARK,
        "timestamp": 1735689600.0,
    })
