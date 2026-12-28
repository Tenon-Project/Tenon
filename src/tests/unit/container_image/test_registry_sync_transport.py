"""镜像仓库账户同步的下行传输与背压处理测试。"""
from unittest.mock import patch

from src.apps.container_image.api import registry_account_manager
from src.apps.core.realtime.gateway_client import GatewayRpcError


def test_registry_sync_sends_direct_data_with_a_unique_request_id():
    """同步应直发数据体，且每次调用使用唯一 request id。"""
    sent_calls = []

    def record_sync(node_uuid, accounts, *, request_id=None, **kwargs):
        """记录一次同步调用的入参并返回成功结果。"""
        sent_calls.append({"node_uuid": node_uuid, "accounts": accounts, "request_id": request_id})
        return {"ok": True}

    with (
        patch.object(registry_account_manager, "get_node_by_uuid", return_value=object()),
        patch.object(
            registry_account_manager,
            "_build_registry_sync_payload",
            return_value=[{"registry_url": "registry.example.com"}],
        ),
        patch.object(
            registry_account_manager.default_docker_rpc,
            "registry_sync",
            side_effect=record_sync,
        ),
    ):
        assert registry_account_manager.sync_registry_accounts_to_node("node-1")
        assert registry_account_manager.sync_registry_accounts_to_node("node-1")

    first, second = sent_calls
    assert first["node_uuid"] == "node-1"
    assert first["accounts"] == [{"registry_url": "registry.example.com"}]
    assert first["request_id"]
    assert first["request_id"] != second["request_id"]


def test_registry_sync_reports_backpressure_rejection():
    """节点背压拒绝时同步应安全返回假值而不抛异常。"""
    with (
        patch.object(registry_account_manager, "get_node_by_uuid", return_value=object()),
        patch.object(registry_account_manager, "_build_registry_sync_payload", return_value=[]),
        patch.object(
            registry_account_manager.default_docker_rpc,
            "registry_sync",
            side_effect=GatewayRpcError("NODE_BACKPRESSURE_LIMIT_EXCEEDED", "backpressure"),
        ),
    ):
        assert not registry_account_manager.sync_registry_accounts_to_node("node-1")
