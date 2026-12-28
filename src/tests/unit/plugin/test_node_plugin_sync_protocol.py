"""Panel 管理节点插件同步协议的 gRPC RPC 契约测试。"""
from __future__ import annotations

from unittest.mock import MagicMock, patch

from src.apps.node_manager.rpc.plugin import PluginRpcClient
from src.apps.plugin.core.manager import PluginManager
from src.gen.tenon_proto.method_policy import METHOD_POLICIES
from src.gen.tenon_proto.tenon.node.v1 import plugin_pb2


def test_plugin_sync_grpc_methods_require_critical_signature() -> None:
    """PluginService 同步、卸载与调用均要求签名校验。"""
    for full_method in (
        "/tenon.node.v1.PluginService/SyncBundle",
        "/tenon.node.v1.PluginService/UninstallBundle",
        "/tenon.node.v1.PluginService/Invoke",
    ):
        assert METHOD_POLICIES[full_method].critical is True


def test_plugin_rpc_sync_bundle_builds_typed_protobuf() -> None:
    """PluginRpcClient.sync_bundle 构造完整签名字段与包摘要。"""
    captured: dict[str, object] = {}

    def _fake_unary(self, node_uuid, full_method, req, resp_cls, **kwargs):
        """替身 RPC 调用：捕获目标节点、方法与请求体。"""
        captured["node_uuid"] = node_uuid
        captured["full_method"] = full_method
        captured["req"] = req
        return plugin_pb2.PluginSyncBundleResponse(
            plugin_id=req.plugin_id,
            ok=True,
            sync_request_id=req.sync_request_id,
        )

    payload = {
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
    client = PluginRpcClient()
    with patch.object(PluginRpcClient, "_unary_sync", _fake_unary):
        resp = client.sync_bundle("node-a", payload)

    assert captured["node_uuid"] == "node-a"
    assert captured["full_method"] == "/tenon.node.v1.PluginService/SyncBundle"
    assert captured["req"].bundle_signature == "c2lnbmF0dXJl"
    assert resp["ok"] is True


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
