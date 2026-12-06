from unittest.mock import AsyncMock, patch

import pytest

from src.apps.group.file_send.node_protocol import (
    NodeCallbackPayloadError,
    parse_deploy_bundle_complete,
    parse_deploy_bundle_progress,
)
from src.apps.node_manager.node_client.files import (
    deploy_bundle_complete,
    deploy_bundle_progress,
)


TASK_UUID = "00000000-0000-0000-0000-000000000001"


def test_v2_node_callback_parsers_accept_exact_protocol_payloads():
    progress = parse_deploy_bundle_progress(
        {
            "task_uuid": TASK_UUID,
            "event": "file_done",
            "file": "releases/app.bin",
            "downloaded": 1,
            "timestamp": 1_750_000_000.25,
        }
    )
    complete = parse_deploy_bundle_complete(
        {
            "task_uuid": TASK_UUID,
            "status": "failure",
            "error": "download failed",
            "downloaded": 1,
            "skipped": 2,
            "timestamp": 1_750_000_001.25,
        }
    )

    assert progress.task_uuid == TASK_UUID
    assert progress.downloaded == 1
    assert complete.status == "failure"
    assert complete.skipped == 2


@pytest.mark.parametrize(
    "payload",
    (
        None,
        {},
        {
            "task_uuid": TASK_UUID,
            "event": "file_done",
            "file": "app.bin",
            "downloaded": 1,
            "timestamp": 1.0,
            "unknown": True,
        },
        {
            "task_uuid": TASK_UUID,
            "event": "file_done",
            "file": "../escape.bin",
            "downloaded": 1,
            "timestamp": 1.0,
        },
        {
            "task_uuid": TASK_UUID,
            "event": "file_done",
            "file": "app.bin",
            "downloaded": True,
            "timestamp": 1.0,
        },
        {
            "task_uuid": TASK_UUID,
            "event": "file_done",
            "file": "app.bin",
            "downloaded": 1,
            "timestamp": float("nan"),
        },
    ),
)
def test_v2_progress_parser_rejects_malformed_or_unknown_payload(payload):
    with pytest.raises(NodeCallbackPayloadError):
        parse_deploy_bundle_progress(payload)


@pytest.mark.parametrize(
    "payload",
    (
        None,
        {},
        {
            "task_uuid": TASK_UUID,
            "status": "success",
            "error": "",
            "downloaded": 1,
            "skipped": 0,
            "timestamp": 1.0,
            "unknown": True,
        },
        {
            "task_uuid": TASK_UUID,
            "status": "completed",
            "error": "",
            "downloaded": 1,
            "skipped": 0,
            "timestamp": 1.0,
        },
        {
            "task_uuid": TASK_UUID,
            "status": "success",
            "error": "",
            "downloaded": -1,
            "skipped": 0,
            "timestamp": 1.0,
        },
        {
            "task_uuid": TASK_UUID,
            "status": "failure",
            "error": "x" * 1025,
            "downloaded": 0,
            "skipped": 0,
            "timestamp": 1.0,
        },
    ),
)
def test_v2_complete_parser_rejects_malformed_or_unknown_payload(payload):
    with pytest.raises(NodeCallbackPayloadError):
        parse_deploy_bundle_complete(payload)


class _Consumer:
    def __init__(self):
        self._node_client__node_uuid = "node-1"
        self._node_client__node = object()
        self.close = AsyncMock()


@pytest.mark.asyncio
@pytest.mark.parametrize("handler", (deploy_bundle_progress, deploy_bundle_complete))
async def test_v2_malformed_callback_closes_node_connection_without_state_write(handler):
    consumer = _Consumer()

    with patch(
        "src.apps.group.file_send.services.file_send_service_v2."
        "FileSendServiceV2.update_progress"
    ) as update_progress:
        await handler(consumer, {"task_uuid": TASK_UUID})

    consumer.close.assert_awaited_once_with(3002)
    update_progress.assert_not_called()


@pytest.mark.asyncio
async def test_v2_valid_complete_callback_passes_typed_values_to_service():
    consumer = _Consumer()
    calls = []

    def capture_update(**kwargs):
        calls.append(kwargs)

    payload = {
        "task_uuid": TASK_UUID,
        "status": "success",
        "error": "",
        "downloaded": 1,
        "skipped": 0,
        "timestamp": 1_750_000_001.25,
    }
    with patch(
        "src.apps.group.file_send.services.file_send_service_v2."
        "FileSendServiceV2.update_progress",
        side_effect=capture_update,
    ):
        await deploy_bundle_complete(consumer, payload)

    consumer.close.assert_not_awaited()
    assert calls == [
        {
            "task_uuid": TASK_UUID,
            "node_uuid": "node-1",
            "data": {
                "status": "success",
                "downloaded_files": 1,
                "error_message": "",
            },
            "verified_node": consumer._node_client__node,
        }
    ]
