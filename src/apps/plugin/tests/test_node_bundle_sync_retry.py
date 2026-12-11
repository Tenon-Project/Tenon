from __future__ import annotations

import pytest

from src.apps.core.realtime.gateway_client import GatewayRpcError
from src.apps.plugin.core.manager import PluginManager
from src.apps.workers.errors import RetryableTaskError


class _Manager:
    def _publish_node_plugin_bundle(self, _plugin_id: str) -> dict[str, object]:
        return {"plugin_id": "example", "version": "1"}

    def _send_plugin_sync_to_node(self, _node_uuid: str, _payload: dict[str, object]) -> None:
        raise GatewayRpcError("NODE_OFFLINE", "route is not ready")


def test_node_bundle_sync_defers_when_node_route_is_not_ready() -> None:
    with pytest.raises(RetryableTaskError) as error:
        PluginManager.perform_node_plugin_sync(
            _Manager(),
            plugin_id="example",
            node_uuids=("node-1",),
        )

    assert error.value.retry_after == 10


def test_node_bundle_sync_does_not_retry_permanent_rpc_errors() -> None:
    class PermanentFailureManager(_Manager):
        def _send_plugin_sync_to_node(self, _node_uuid, _payload):
            raise GatewayRpcError("NODE_TOKEN_MISSING", "signing secret is unavailable")

    with pytest.raises(GatewayRpcError, match="signing secret"):
        PluginManager.perform_node_plugin_sync(
            PermanentFailureManager(),
            plugin_id="example",
            node_uuids=("node-1",),
        )
