from __future__ import annotations

from uuid import UUID

from src.apps.agent.services import mcp_sandbox
from src.apps.core.authz.resource import default_resource_authz_service
from src.apps.node_manager.rpc.stdio import default_stdio_rpc


def check_target(user, transport, metadata, *, allowed_nodes=None):
    if "node_uuid" not in metadata:
        return None
    if transport != "stdio":
        raise ValueError("仅 stdio 连接可选择执行节点")
    target = str(UUID(str(metadata["node_uuid"])))
    if (not user or user.disable or (allowed_nodes is not None and target not in allowed_nodes)
            or not default_resource_authz_service.can_node(user, target, "node.docker.write")):
        raise PermissionError("无权使用该节点的 Docker 沙箱")
    return target


def run(server, user, *, timeout_seconds, tool=None, arguments=None, allowed_nodes=None):
    target = check_target(user, server.transport_type, server.metadata, allowed_nodes=allowed_nodes)
    command = mcp_sandbox.resolve_stdio_command(server)
    if target:
        return default_stdio_rpc.run(
            target, command=command, actor_user_id=user.pk, timeout_seconds=timeout_seconds,
            tool=tool, arguments=arguments,
        )
    request = {"id": 1, "jsonrpc": "2.0", "method": "tools/list" if tool is None else "tools/call",
               "params": {} if tool is None else {"name": tool, "arguments": arguments}}
    return mcp_sandbox.run_stdio_session(command, [request], timeout_seconds=timeout_seconds)
