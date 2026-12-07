from unittest.mock import patch

from src.apps.core.realtime import node_command_bus as bus_module
from src.apps.core.realtime.gateway_client import GatewayRpcResult
from src.apps.node_manager.rpc import default_docker_rpc
from src.gen.tenon_proto.tenon.node.v1 import docker_pb2


def test_internal_docker_registry_sync_uses_rpc_without_broadcasting_to_control_group():
    resp = docker_pb2.DockerResultResponse(ok=True, message="ok")
    call_result = GatewayRpcResult(
        ok=True,
        grpc_code=0,
        error_message="",
        response_protobuf=b"",
        latency_ms=1,
        message=resp,
    )
    with (
        patch.object(default_docker_rpc._client, "invoke_unary_sync", return_value=call_result) as invoke_rpc,
        patch.object(bus_module.default_node_command_bus, "send_control_message_sync") as ctrl_send,
        patch.object(bus_module.default_node_command_bus, "send_channel_event_sync") as chan_send,
    ):
        result = default_docker_rpc.registry_sync(
            "node-1",
            [{"registry_url": "https://registry.example.com"}],
            request_id="registry-sync-1",
        )

    assert result["ok"] is True
    invoke_rpc.assert_called_once()
    ctrl_send.assert_not_called()
    chan_send.assert_not_called()
