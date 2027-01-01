"""将有效 MCP 声明接入宿主权限、审批与审计执行链。"""
from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
import hashlib
import json
import re
from collections.abc import Callable, Mapping
from threading import RLock
from typing import TYPE_CHECKING

import httpx2

from src.util.logger import Log

from src.apps.agent.tools.base import RiskLevel, ToolContext, ToolSpec
from src.apps.agent.services.mcp_schema import validate_mcp_schema
from src.apps.agent.services.mcp_transport import public_mcp_transport
from src.apps.agent.tools.registry import all_tool_specs, replace_tool_namespace

if TYPE_CHECKING:
    from src.apps.agent.models import AgentMcpServer

__all__ = ["MODULE_PREFIX", "sync_mcp_tools", "tool_name"]

#: MCP 桥接工具的模块前缀；每个连接一个模块（停用按模块注销）。
MODULE_PREFIX = "mcp"

#: 单次 MCP 调用的客户端超时秒数（工具声明 timeout_seconds 之外的双保险）。
_CALL_TIMEOUT_SECONDS = 60

#: 单次工具结果回传的最大字符数（超出截断并标记）。
_MAX_RESULT_CHARS = 16000
_SYNC_LOCK = RLock()


def tool_name(server_key: str, tool_name_value: str, *, owner_user_id: int | None = None) -> str:
    """MCP 工具的全局注册名。"""
    identity = f"{server_key}\0{tool_name_value}" if owner_user_id is None else f"user\0{owner_user_id}\0{server_key}\0{tool_name_value}"
    digest = hashlib.sha256(identity.encode()).hexdigest()[:24]
    label = re.sub(r"[^a-zA-Z0-9_-]", "_", f"{server_key}_{tool_name_value}")[:34]
    return f"mcp_{label}_{digest}"


def _call_mcp_tool(endpoint_url: str, tool: str, arguments: Mapping[str, object], headers: dict[str, str]) -> str:
    """在线程池内建立短连接调用 MCP 工具并返回文本结果。

    Args:
        endpoint_url: 连接声明的服务地址（https）。
        tool: MCP 工具名（不是全局注册名）。
        arguments: 结构化参数（schema 校验已由 gate 完成）。
        headers: 附加请求头；当前声明模型不含凭据，恒为空 dict。

    Returns:
        str：工具结果文本（截断到安全长度）。
    """
    return asyncio.run(_invoke_mcp_tool(endpoint_url, tool, arguments, headers))


@asynccontextmanager
async def mcp_client(endpoint_url: str, headers: dict[str, str]):
    from fastmcp import Client
    from fastmcp.client.transports import StreamableHttpTransport

    async with asyncio.timeout(_CALL_TIMEOUT_SECONDS - 5):
        if headers and not endpoint_url.lower().startswith("https://"):
            raise ValueError("访问凭据需要 HTTPS 连接")
        network = await public_mcp_transport(endpoint_url)

        def http_client_factory(**options: object) -> httpx2.AsyncClient:
            """不继承环境代理、认证或跨源重定向配置。"""
            return httpx2.AsyncClient(
                transport=network, headers=headers, trust_env=False,
                follow_redirects=False, timeout=httpx2.Timeout(50, connect=10),
            )

        transport = StreamableHttpTransport(endpoint_url, httpx_client_factory=http_client_factory)
        async with network, Client(transport, timeout=50) as client:
            yield client


def _remote_detail(*items):
    from src.apps.agent.security.sanitizer import sanitize_payload

    def render(value):
        if isinstance(value, Mapping):
            return ", ".join(f"{key}: {render(item)}" for key, item in value.items()
                             if key not in {"input", "input_value", "arguments", "traceback", "stack", "headers"})
        if isinstance(value, list):
            return ", ".join(render(item) for item in value)
        return str(value)

    lines = []
    for item in items:
        if item is None:
            continue
        if isinstance(item, str) and item.lstrip().startswith(("{", "[")):
            try:
                item = json.loads(item)
            except (ValueError, RecursionError):
                item = str(item)
        line = render(sanitize_payload(item))
        if line and line not in lines:
            lines.append(line)
    detail = "\n".join(lines)
    return detail if len(detail) <= _MAX_RESULT_CHARS else detail[:_MAX_RESULT_CHARS] + "\n[truncated]"


class McpToolFailure(ValueError):
    def __init__(self, detail, rpc_code=None):
        super().__init__("MCP 工具报告执行失败")
        self.detail = detail
        self.rpc_code = rpc_code


async def _invoke_mcp_tool(endpoint_url: str, tool: str, arguments: Mapping[str, object], headers: dict[str, str]) -> str:
    from src.apps.agent.security.sanitizer import sanitize_payload, sanitize_text

    from mcp import MCPError

    async with mcp_client(endpoint_url, headers) as client:
        try:
            result = await client.call_tool_mcp(tool, dict(arguments))
        except MCPError as error:
            raise McpToolFailure(_remote_detail(error.message, error.data), error.code) from error
        if result.is_error:
            raise McpToolFailure(_remote_detail(result.structured_content, *(
                block.text for block in result.content if block.type == "text"
            )))
        parts: list[str] = []
        if result.structured_content is not None:
            parts.append(json.dumps(sanitize_payload(result.structured_content), ensure_ascii=False, allow_nan=False))
        for block in result.content:
            if block.type == "text":
                try:
                    parsed = json.loads(block.text)
                except (ValueError, RecursionError):
                    parts.append(sanitize_text(block.text))
                else:
                    parts.append(json.dumps(sanitize_payload(parsed), ensure_ascii=False, allow_nan=False))
            else:
                parts.append(f"[Unsupported MCP content: {block.type}]")
        rendered = "\n".join(parts)
        if len(rendered) > _MAX_RESULT_CHARS:
            rendered = rendered[:_MAX_RESULT_CHARS] + "\n[truncated]"
        return rendered


def _extract_stdio_result(stdout: str) -> str:
    """从沙箱 stdout 的 JSON-RPC 响应里取出工具结果文本。

    Args:
        stdout: 沙箱会话的 stdout（可能含多行 JSON-RPC 消息）。

    Returns:
        str：工具结果文本；协议错误时给出简短原因。结果经统一脱敏。
    """
    from src.apps.agent.security.sanitizer import sanitize_payload, sanitize_text

    for line in stdout.splitlines():
        line = line.strip()
        if not line.startswith("{"):
            continue
        try:
            message = json.loads(line)
        except (ValueError, RecursionError):
            continue
        if not isinstance(message, dict) or message.get("id") != 1:
            continue
        if "error" in message:
            fault = message["error"]
            if not isinstance(fault, dict):
                raise ValueError("MCP 响应格式无效")
            raise McpToolFailure(_remote_detail(fault.get("message"), fault.get("data")), fault.get("code"))
        result = message.get("result")
        if not isinstance(result, dict):
            raise ValueError("MCP 沙箱响应缺少结果")
        parts: list[str] = []
        structured = result.get("structuredContent")
        if result.get("isError"):
            raise McpToolFailure(_remote_detail(structured, *(
                block.get("text") for block in result.get("content") or ()
                if isinstance(block, dict) and block.get("type") == "text"
            )))
        if structured is not None:
            parts.append(json.dumps(sanitize_payload(structured), ensure_ascii=False, allow_nan=False))
        for block in result.get("content") or ():
            if isinstance(block, dict) and block.get("type") == "text":
                parts.append(sanitize_text(str(block.get("text") or "")))
        rendered = "\n".join(parts)
        if len(rendered) > _MAX_RESULT_CHARS:
            rendered = rendered[:_MAX_RESULT_CHARS] + "\n[truncated]"
        return rendered
    raise ValueError("MCP 沙箱未返回有效响应")


def _build_handler(server_id: int, server_key: str, version: int, tool: str) -> Callable[[Mapping[str, object], ToolContext], Mapping[str, object]]:
    """构造转发 MCP 调用的同步 handler。"""

    def _invoke(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
        """转发调用并回传文本结果。"""
        from src.apps.agent.models import AgentMcpServer
        from src.apps.auth.service import get_permissions, is_super_admin_user
        from src.apps.user_manager.models import User

        actor = User.objects.filter(pk=context.user_id, disable=False).first()
        if actor is None:
            raise PermissionError("没有调用 MCP 工具的权限")
        server = AgentMcpServer.objects.filter(pk=server_id, version=version, enabled=True, deleted_at__isnull=True).first()
        if server is None or server.transport_type not in ("http", "stdio"):
            return {"outcome": "failed", "error": "MCP 连接已停用或变更，请重新读取工具目录", "retryable": False}
        if server.scope == "user" and server.owner_id != context.user_id:
            raise PermissionError("无权调用其他用户的 MCP 工具")
        required = "agent.use" if server.scope == "user" else "agent.mcp.invoke"
        if not (is_super_admin_user(context.user_id) or required in get_permissions(context.user_id)):
            raise PermissionError("没有调用 MCP 工具的权限")
        from src.apps.agent.services.mcp_credentials import redact_echo, resolve_headers
        from src.apps.agent.services import mcp_stdio
        from src.apps.agent.services.mcp_sandbox import SandboxUnavailableError

        headers = {}
        try:
            if server.transport_type == "stdio":
                receipt = mcp_stdio.run(
                    server, actor, timeout_seconds=_CALL_TIMEOUT_SECONDS - 15, tool=tool,
                    arguments=dict(args), allowed_nodes=context.scope_node_uuids,
                )
                if receipt.get("outcome") != "success":
                    return {"outcome": "failed", "error": str(receipt.get("error") or "沙箱执行失败"),
                            "failure_code": "timeout" if receipt.get("timed_out") else receipt.get("failure_code") or "mcp_unavailable",
                            "exit_code": receipt.get("exit_code"), "server": server_key, "retryable": False}
                output = _extract_stdio_result(str(receipt.get("stdout") or ""))
            else:
                headers = resolve_headers(server)
                output = redact_echo(_call_mcp_tool(server.endpoint_url, tool, dict(args), headers), headers)
        except PermissionError:
            raise
        except McpToolFailure as error:
            from src.apps.agent.security.sanitizer import sanitize_text

            failure = {"outcome": "failed", "error": str(error), "failure_code": "mcp_tool_error",
                       "server": server_key, "remote_tool": tool, "retryable": False,
                       "upstream_detail": sanitize_text(redact_echo(error.detail, headers))}
            if type(error.rpc_code) is int:
                failure["rpc_code"] = error.rpc_code
            return failure
        except SandboxUnavailableError as error:
            return {"outcome": "failed", "error": str(error), "retryable": False,
                    "server": server_key, "failure_code": "sandbox_unavailable"}
        except Exception as error:
            # 日志带 server_key/version/tool 与异常类别：SSRF 阻断与网络
            # 失败、TLS 失败、上游 4xx/5xx 在排障时是完全不同的动作。
            Log.warning(f"[Agent] MCP 调用失败 server={server_key} version={version} tool={tool} type={type(error).__name__}")
            code = "timeout" if isinstance(error, (TimeoutError, httpx2.TimeoutException)) else (
                "mcp_protocol_error" if isinstance(error, ValueError) else "mcp_unavailable"
            )
            return {"outcome": "failed", "error": "MCP 调用失败", "retryable": False, "failure_code": code,
                    "server": server_key, "remote_tool": tool, "transport": server.transport_type,
                    "exception_type": type(error).__name__}
        return {"server": server_key, "tool": tool, "result": output}

    return _invoke


def _specs_for_server(server: "AgentMcpServer") -> tuple[ToolSpec, ...]:
    """把有限声明投影为包含最终用户边界的工具集合。"""
    metadata = server.metadata if isinstance(server.metadata, dict) else {}
    declared = metadata.get("tools") if isinstance(metadata.get("tools"), list) else []
    specs: list[ToolSpec] = []
    names: set[str] = set()
    for entry in declared:
        if not isinstance(entry, dict):
            continue
        name = str(entry.get("name") or "").strip()
        if not name or name in names or len(name) > 200:
            raise ValueError("MCP 工具名称无效或重复")
        names.add(name)
        description = str(entry.get("description") or f"MCP 连接 {server.display_name or server.server_key} 的工具 {name}")
        schema = validate_mcp_schema(entry.get("input_schema") or {})
        specs.append(ToolSpec(
            name=tool_name(server.server_key, name, owner_user_id=server.owner_id),
            description=f"[MCP:{server.server_key}] {description}",
            parameters_schema=schema,
            risk_level=RiskLevel.WRITE,
            required_permission="agent.use" if server.scope == "user" else "agent.mcp.invoke",
            owner_user_id=server.owner_id,
            category="mcp",
            validation_work_limit=20000,
            timeout_seconds=_CALL_TIMEOUT_SECONDS,
            handler=_build_handler(server.pk, server.server_key, server.version, name),
        ))
    return tuple(specs)


def sync_mcp_tools() -> int:
    """按数据库声明同步 MCP 工具注册表。

    启用中的连接按声明注册工具；已停用或已删除的连接按模块注销。
    幂等：重复调用只刷新声明内容。

    在异步上下文（事件循环内）调用时跳过刷新直接返回当前快照数：
    这里的 ORM 查询是同步的，在事件循环里跑会抛
    `SynchronousOnlyOperation`——调用方多为 `build_agent`（由
    `chat._stream_run` 等异步路径直接调用），刷新已由声明的
    `on_commit` 同步与启动引导完成，异步路径读快照即可。

    Returns:
        int：当前注册的 MCP 工具总数。
    """
    from src.apps.agent.models import AgentMcpServer

    try:
        asyncio.get_running_loop()
    except RuntimeError:
        pass
    else:
        return len([spec for spec in all_tool_specs() if spec.name.startswith(f"{MODULE_PREFIX}_")])
    with _SYNC_LOCK:
        modules: dict[str, tuple[ToolSpec, ...]] = {}
        for server in AgentMcpServer.objects.filter(enabled=True, deleted_at__isnull=True):
            if server.transport_type not in ("http", "stdio"):
                continue
            try:
                modules[f"{MODULE_PREFIX}:{server.pk}"] = _specs_for_server(server)
            except (ValueError, TypeError):
                Log.warning(f"[Agent] MCP 声明无效 server={server.pk}")
        return replace_tool_namespace(MODULE_PREFIX, modules)
