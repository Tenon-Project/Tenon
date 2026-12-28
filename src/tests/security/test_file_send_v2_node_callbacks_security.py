"""V2 文件分发节点回调载荷解析与网关处理器的安全测试。"""

from unittest.mock import patch

import pytest

from src.apps.group.file_send.node_protocol import (
    NodeCallbackPayloadError,
    parse_deploy_bundle_complete,
    parse_deploy_bundle_progress,
)
from src.apps.node_manager.workers.gateway_async_handlers import (
    _on_deploy_bundle_complete,
    _on_deploy_bundle_progress,
)


TASK_UUID = "00000000-0000-0000-0000-000000000001"


def test_v2_node_callback_parsers_accept_exact_protocol_payloads():
    """解析器接受严格符合协议的进度与完成回调载荷。"""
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
    """进度解析器拒绝畸形、未知字段与非法取值载荷。"""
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
    """完成解析器拒绝畸形、未知字段、非法状态与超长错误载荷。"""
    with pytest.raises(NodeCallbackPayloadError):
        parse_deploy_bundle_complete(payload)


@pytest.mark.parametrize("handler", (_on_deploy_bundle_progress, _on_deploy_bundle_complete))
def test_v2_malformed_callback_ignored_without_state_write(handler):
    """畸形回调被忽略且不写任何进度状态。"""
    with patch(
        "src.apps.group.file_send.services.file_send_service_v2."
        "FileSendServiceV2.update_progress"
    ) as update_progress:
        handler("node-1", {"task_uuid": TASK_UUID})

    update_progress.assert_not_called()


def test_v2_valid_complete_callback_passes_typed_values_to_service():
    """合法完成回调把类型化字段与已验证节点传给 service。"""
    calls = []
    fake_node = object()

    def capture_update(**kwargs):
        """捕获 service 收到的更新参数。"""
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
    ), patch(
        "src.apps.node_manager.models.Node.objects.filter",
    ) as filter_mock:
        filter_mock.return_value.first.return_value = fake_node
        _on_deploy_bundle_complete("node-1", payload)

    assert calls == [
        {
            "task_uuid": TASK_UUID,
            "node_uuid": "node-1",
            "data": {
                "status": "success",
                "downloaded_files": 1,
                "error_message": "",
            },
            "verified_node": fake_node,
        }
    ]
