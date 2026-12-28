"""CommandExecutionService.ExecShellSingle Protobuf 与 AsyncNodeEvent 契约测试。"""
from __future__ import annotations

from src.apps.node_manager.workers.gateway_async_handlers import ASYNC_PAYLOAD_HANDLERS
from src.gen.tenon_proto.method_policy import METHOD_POLICIES
from src.gen.tenon_proto.tenon.gateway.v1 import async_events_pb2
from src.gen.tenon_proto.tenon.node.v1 import command_pb2


def test_exec_shell_single_policy_and_proto_contract() -> None:
    """验证单条 Shell 执行方法的签名策略、请求字段与异步事件处理器均已对齐。"""
    assert METHOD_POLICIES["/tenon.node.v1.CommandExecutionService/ExecShellSingle"].critical is True
    req_fields = set(command_pb2.ExecShellSingleRequest.DESCRIPTOR.fields_by_name)
    assert {"request_id", "shell", "base_path", "timeout_seconds", "capture_stdout", "max_output_lines"}.issubset(req_fields)
    async_fields = set(async_events_pb2.AsyncNodeEvent.DESCRIPTOR.fields_by_name)
    assert "shell_single_output" in async_fields
    assert "shell_single_completed" in async_fields
    assert "shell_single_output" in ASYNC_PAYLOAD_HANDLERS
    assert "shell_single_completed" in ASYNC_PAYLOAD_HANDLERS
