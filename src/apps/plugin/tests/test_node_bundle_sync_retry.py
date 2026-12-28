"""节点插件 bundle 同步的重试行为测试：路由未就绪时延迟重试，永久性 RPC 错误不重试。"""
from __future__ import annotations

import pytest

from src.apps.core.realtime.gateway_client import GatewayRpcError
from src.apps.plugin.core.manager import PluginManager
from src.apps.workers.errors import RetryableTaskError


class _Manager:
    """测试替身：模拟插件管理器发布 bundle 与向节点下发同步指令。"""

    def _publish_node_plugin_bundle(self, _plugin_id: str) -> dict[str, object]:
        """返回固定的 bundle 描述（发布成功桩）。"""
        return {"plugin_id": "example", "version": "1"}

    def _send_plugin_sync_to_node(self, _node_uuid: str, _payload: dict[str, object]) -> None:
        """始终抛出网关 RPC 错误，模拟节点下发失败。"""
        raise GatewayRpcError("NODE_OFFLINE", "route is not ready")


def test_node_bundle_sync_defers_when_node_route_is_not_ready() -> None:
    """节点路由未就绪（NODE_OFFLINE）时同步转为可重试错误并延迟 10 秒。"""
    with pytest.raises(RetryableTaskError) as error:
        PluginManager.perform_node_plugin_sync(
            _Manager(),
            plugin_id="example",
            node_uuids=("node-1",),
        )

    assert error.value.retry_after == 10


def test_node_bundle_sync_does_not_retry_permanent_rpc_errors() -> None:
    """永久性 RPC 错误（签名密钥缺失）不触发重试，直接抛出。"""
    class PermanentFailureManager(_Manager):
        """模拟签名密钥缺失等永久性下发失败的替身。"""

        def _send_plugin_sync_to_node(self, _node_uuid, _payload):
            """始终抛出 NODE_TOKEN_MISSING 永久错误。"""
            raise GatewayRpcError("NODE_TOKEN_MISSING", "signing secret is unavailable")

    with pytest.raises(GatewayRpcError, match="signing secret"):
        PluginManager.perform_node_plugin_sync(
            PermanentFailureManager(),
            plugin_id="example",
            node_uuids=("node-1",),
        )
