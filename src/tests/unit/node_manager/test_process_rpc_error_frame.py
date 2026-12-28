"""节点进程快照 RPC 的错误帧处理测试。

节点侧拦截器（如 safe flag 闸门）以带 gRPC 错误码的尾帧表达拒绝：
payload 为空、``message`` 为 None，但 ``grpc_code``/``error_message`` 有值。
消费方必须按错误码抛出类型化错误，而不是把拒绝误判成空快照。
"""
from __future__ import annotations

from unittest.mock import MagicMock

from django.test import SimpleTestCase

from src.apps.core.realtime.gateway_client import GatewayRpcError, GatewayStreamChunk
from src.apps.node_manager.rpc.process import ProcessRpcClient
from src.gen.tenon_proto.tenon.node.v1 import process_pb2


def _chunk(grpc_code: int, error_message: str, message: object | None) -> GatewayStreamChunk:
    """构造指定错误码与载荷的流式响应帧。"""
    return GatewayStreamChunk(
        seq=1,
        response_protobuf=b"",
        eof=True,
        grpc_code=grpc_code,
        error_message=error_message,
        message=message,
    )


class ProcessRpcErrorFrameTest(SimpleTestCase):
    """验证进程 RPC 客户端对错误帧的类型化处理。"""

    def test_error_frame_raises_typed_error_instead_of_empty_snapshot(self):
        """错误帧应抛出类型化错误而非返回空快照。"""
        client = MagicMock()
        client.invoke_server_stream_sync.return_value = [
            _chunk(7, "Operation disabled by safe flag: process_list", None)
        ]
        rpc = ProcessRpcClient(client)
        with self.assertRaises(GatewayRpcError) as ctx:
            rpc.get_process_snapshot("node-1")
        self.assertEqual(ctx.exception.code, "PERMISSION_DENIED")
        self.assertIn("process_list", ctx.exception.message)
        self.assertEqual(ctx.exception.grpc_code, 7)

    def test_unavailable_error_frame_maps_to_node_offline(self):
        """UNAVAILABLE 错误帧映射为 NODE_OFFLINE。"""
        client = MagicMock()
        client.invoke_server_stream_sync.return_value = [_chunk(14, "unavailable", None)]
        rpc = ProcessRpcClient(client)
        with self.assertRaises(GatewayRpcError) as ctx:
            rpc.get_process_snapshot("node-1")
        self.assertEqual(ctx.exception.code, "NODE_OFFLINE")

    def test_success_frame_still_maps_snapshot_rows(self):
        """成功帧的进程快照仍正确映射为字典行。"""
        snapshot = process_pb2.ProcessListSnapshot()
        entry = snapshot.process_list.add()
        entry.pid = 4321
        entry.name = "python3"
        entry.username = "worker"
        entry.status = "running"
        entry.cpu_percent = 1.5
        entry.memory_usage = 2.0
        entry.swap_usage = 1024

        client = MagicMock()
        client.invoke_server_stream_sync.return_value = [_chunk(0, "", snapshot)]
        rpc = ProcessRpcClient(client)
        rows = rpc.get_process_snapshot("node-1")
        self.assertEqual(rows, [{
            "pid": 4321,
            "name": "python3",
            "username": "worker",
            "status": "running",
            "cpu_percent": 1.5,
            "memory_usage": 2.0,
            "swap_usage": 1024,
        }])
