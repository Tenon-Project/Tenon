from __future__ import annotations

import json
from uuid import uuid4

from src.apps.node_manager.rpc.registry import DomainRpcBase
from src.gen.tenon_proto.tenon.node.v1 import stdio_pb2


class StdioRpcClient(DomainRpcBase):
    SVC = "/tenon.node.v1.StdioService"

    def run(self, node_uuid, *, command, actor_user_id, timeout_seconds, tool=None, arguments=None):
        request = stdio_pb2.McpSessionRequest(
            request_id=str(uuid4()), command=command, timeout_seconds=timeout_seconds,
        )
        if tool is None:
            request.list_tools = True
        else:
            request.call.name = tool
            request.call.arguments_json = json.dumps(
                arguments, ensure_ascii=False, allow_nan=False, separators=(",", ":"),
            ).encode()
        response = self._unary_sync(
            node_uuid, self.SVC + "/RunMcpSession", request, stdio_pb2.McpSessionResponse,
            actor_user_id=actor_user_id, timeout_ms=(timeout_seconds + 14) * 1000,
        )
        if response.request_id != request.request_id or len(response.stdout) > 2 * 1024 * 1024:
            raise ValueError("节点返回的会话编号或响应大小无效")
        if response.error_code or not response.stdout:
            return {"outcome": "failed", "timed_out": response.error_code == "timeout",
                    "failure_code": response.error_code, "error": "节点 stdio 会话失败"}
        return {"outcome": "success", "stdout": response.stdout.decode("utf-8")}


default_stdio_rpc = StdioRpcClient()
