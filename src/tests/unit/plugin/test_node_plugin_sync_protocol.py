"""Panel 管理节点插件同步协议的通用契约测试。"""
from __future__ import annotations

import asyncio
from unittest.mock import MagicMock

from src.apps.node_manager.node_client import plugins as plugin_client
from src.apps.node_manager.protocol import (
    PLUGIN_SYNC,
    PLUGIN_SYNC_RESULT,
    PLUGIN_RUNTIME_LOG,
    Direction,
    SecurityLevel,
    get_all_actions,
)
from src.apps.plugin.core.manager import PluginManager


class _Consumer:
    """记录 Panel 向节点发送的动作。"""

    def __init__(self) -> None:
        self._node_client__node_uuid = "node-a"
        self.sent: list[tuple[str, dict[str, object]]] = []

    async def send_action(self, action: str, payload: dict[str, object]) -> None:
        """记录一次节点动作下发。"""
        self.sent.append((action, payload))


def test_plugin_sync_protocol_is_signed_and_directional() -> None:
    """同步和结果动作必须是双端静态、签名、定向契约。"""
    actions = get_all_actions()
    assert actions[PLUGIN_SYNC].direction is Direction.SERVER_TO_NODE
    assert actions[PLUGIN_SYNC].security is SecurityLevel.SIGNED
    assert actions[PLUGIN_SYNC].protocol_version == 9
    assert actions[PLUGIN_SYNC_RESULT].direction is Direction.NODE_TO_SERVER
    assert actions[PLUGIN_SYNC_RESULT].security is SecurityLevel.SIGNED
    assert actions[PLUGIN_SYNC_RESULT].protocol_version == 9
    assert actions[PLUGIN_RUNTIME_LOG].direction is Direction.NODE_TO_SERVER
    assert actions[PLUGIN_RUNTIME_LOG].security is SecurityLevel.SIGNED
    assert actions[PLUGIN_RUNTIME_LOG].protocol_version == 10


def test_plugin_runtime_log_is_strict_and_attributed_to_node() -> None:
    """节点插件日志必须严格校验并带 node/plugin 归属。"""
    consumer = _Consumer()
    payload = {
        "plugin_id": "sample-runtime",
        "level": "INFO",
        "event": "plugin_log",
        "message": "worker ready",
        "sequence": 1,
        "timestamp": 1_700_000_000.0,
    }
    log_info = MagicMock()
    original = plugin_client.Log.info
    plugin_client.Log.info = log_info
    try:
        asyncio.run(plugin_client.plugin_runtime_log(consumer, payload))
    finally:
        plugin_client.Log.info = original
    log_info.assert_called_once()
    assert "node-a" in log_info.call_args.args[0]
    assert "sample-runtime" in log_info.call_args.args[0]


def test_plugin_sync_channel_event_sends_inline_payload() -> None:
    """Channel 事件应原样转成节点同步动作。"""
    consumer = _Consumer()
    event = {
        "plugin_id": "sample-runtime",
        "version": "1.0.0",
        "bundle_url": "https://objects.invalid/runtime.tar.gz",
        "sha256": "a" * 64,
        "size_bytes": 10,
        "archive_format": "tar.gz",
        "sync_request_id": "2ae19ef2-8df6-4a62-9ded-e6423cf7ed71",
        "signature_schema": "tenon.node-plugin-bundle.v2",
        "signature_scheme": "ml-dsa-87",
        "signing_key_id": "test-publisher",
        "bundle_signature": "c2lnbmF0dXJl",
        "signature_issued_at": 1_700_000_000,
        "signature_expires_at": 1_700_003_600,
    }

    asyncio.run(plugin_client.plugin_sync(consumer, event))

    assert consumer.sent == [(PLUGIN_SYNC, event)]


def test_manager_enqueues_one_bundle_task_for_all_online_nodes(monkeypatch) -> None:
    """启用路径只入队一个任务，不在请求线程打包或访问对象存储。"""
    PluginManager.reset()
    manager = PluginManager()
    manager._get_manifest_for_plugin = MagicMock(return_value=(
        {
            "id": "sample-runtime",
            "version": "1.0.0",
            "node_bundle": {
                "path": "node",
                "permissions": ["node.action"],
                "runtime_capabilities": [],
            },
        },
        "sample-runtime",
        "/tmp/sample-runtime",
    ))
    manager._get_online_nodes = MagicMock(return_value=["node-a", "node-b"])
    queued: list[tuple[str, str, dict[str, object]]] = []
    monkeypatch.setattr(
        "src.apps.workers.task_queue.TaskQueue.enqueue",
        lambda queue, task_type, payload, **kwargs: queued.append((queue, task_type, payload)) or "task-1",
    )

    try:
        manager._notify_nodes_plugin_sync("sample-runtime")
    finally:
        PluginManager.reset()

    assert queued == [(
        "default",
        "plugin.node_bundle.sync",
        {
            "plugin_id": "sample-runtime",
            "node_uuids": ["node-a", "node-b"],
        },
    )]


def test_worker_builds_bundle_once_and_sends_all_nodes(monkeypatch) -> None:
    """Worker 应构建一次 bundle，再向任务内全部节点分发。"""
    PluginManager.reset()
    manager = PluginManager()
    payload = {
        "plugin_id": "sample-runtime",
        "version": "1.0.0",
        "bundle_url": "https://objects.invalid/runtime.tar.gz",
        "sha256": "a" * 64,
        "size_bytes": 10,
        "archive_format": "tar.gz",
        "sync_request_id": "2ae19ef2-8df6-4a62-9ded-e6423cf7ed71",
    }
    manager._publish_node_plugin_bundle = MagicMock(return_value=payload)
    sent: list[tuple[str, dict[str, object]]] = []
    manager._send_plugin_sync_to_node = lambda node_uuid, value: sent.append((node_uuid, value))

    try:
        result = manager.perform_node_plugin_sync(
            plugin_id="sample-runtime",
            node_uuids=("node-a", "node-b"),
        )
    finally:
        PluginManager.reset()

    manager._publish_node_plugin_bundle.assert_called_once_with("sample-runtime")
    assert sent == [("node-a", payload), ("node-b", payload)]
    assert result == {"published": True, "sent_nodes": 2}
