"""将有效 MCP 声明接入宿主权限、审批与审计执行链。"""
from __future__ import annotations

import asyncio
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

    Parameters
    ----------
    endpoint_url:
        连接声明的服务地址（https）。
    tool:
        MCP 工具名（不是全局注册名）。
    arguments:
        结构化参数（schema 校验已由 gate 完成）。
    headers:
        附加请求头；当前声明模型不含凭据，恒为空 dict。

    Returns
    -------
    str
        工具结果文本（截断到安全长度）。
    """
    return asyncio.run(_invoke_mcp_tool(endpoint_url, tool, arguments, headers))


async def _invoke_mcp_tool(endpoint_url: str, tool: str, arguments: Mapping[str, object], headers: dict[str, str]) -> str:
    """在同一生命周期内完成握手、调用和连接清理。"""
    from fastmcp import Client
    from fastmcp.client.transports import StreamableHttpTransport
    from src.apps.agent.security.sanitizer import sanitize_payload, sanitize_text

    async with asyncio.timeout(_CALL_TIMEOUT_SECONDS - 5):
        network = await public_mcp_transport(endpoint_url)

        def http_client_factory(**options: object) -> httpx2.AsyncClient:
            """不继承环境代理、认证或跨源重定向配置。"""
            return httpx2.AsyncClient(
                transport=network, headers=headers, trust_env=False,
                follow_redirects=False, timeout=httpx2.Timeout(50, connect=10),
            )

        transport = StreamableHttpTransport(endpoint_url, httpx_client_factory=http_client_factory)
        async with network, Client(transport, timeout=50) as client:
            result = await client.call_tool_mcp(tool, dict(arguments))
        if result.is_error:
            raise ValueError("MCP 工具报告执行失败")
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
                parts.append(f"[MCP 内容类型暂不支持：{block.type}]")
        rendered = "\n".join(parts)
        if len(rendered) > _MAX_RESULT_CHARS:
            rendered = rendered[:_MAX_RESULT_CHARS] + "\n…(已截断)"
        return rendered


def _extract_stdio_result(stdout: str) -> str:
    """从沙箱 stdout 的 JSON-RPC 响应里取出工具结果文本。

    Parameters
    ----------
    stdout:
        沙箱会话的 stdout（可能含多行 JSON-RPC 消息）。

    Returns
    -------
    str
        工具结果文本；协议错误时给出简短原因。结果经统一脱敏。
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
            raise ValueError(f"MCP 工具报告执行失败: {message['error'].get('message', '')}" if isinstance(message.get("error"), dict) else "MCP 工具报告执行失败")
        result = message.get("result")
        if not isinstance(result, dict):
            raise ValueError("MCP 沙箱响应缺少结果")
        if result.get("isError"):
            raise ValueError("MCP 工具报告执行失败")
        parts: list[str] = []
        structured = result.get("structuredContent")
        if structured is not None:
            parts.append(json.dumps(sanitize_payload(structured), ensure_ascii=False, allow_nan=False))
        for block in result.get("content") or ():
            if isinstance(block, dict) and block.get("type") == "text":
                parts.append(sanitize_text(str(block.get("text") or "")))
        rendered = "\n".join(parts)
        if len(rendered) > _MAX_RESULT_CHARS:
            rendered = rendered[:_MAX_RESULT_CHARS] + "\n…(已截断)"
        return rendered
    raise ValueError("MCP 沙箱未返回有效响应")


def _build_handler(server_id: int, server_key: str, version: int, tool: str) -> Callable[[Mapping[str, object], ToolContext], Mapping[str, object]]:
    """构造转发 MCP 调用的同步 handler。"""

    def _invoke(args: Mapping[str, object], context: ToolContext) -> Mapping[str, object]:
        """转发调用并回传文本结果。"""
        from src.apps.agent.models import AgentMcpServer
        from src.apps.auth.service import get_permissions, is_super_admin_user
        from src.apps.user_manager.models import User

        if not context.user_id or not User.objects.filter(pk=context.user_id, disable=False).exists():
            raise PermissionError("没有调用 MCP 工具的权限")
        server = AgentMcpServer.objects.filter(pk=server_id, version=version, enabled=True, deleted_at__isnull=True).first()
        if server is None or server.transport_type not in ("http", "stdio"):
            return {"outcome": "failed", "error": "MCP 连接已停用或变更，请重新读取工具目录", "retryable": False}
        if server.scope == "user" and server.owner_id != context.user_id:
            raise PermissionError("无权调用其他用户的 MCP 工具")
        required = "agent.use" if server.scope == "user" else "agent.mcp.invoke"
        if not (is_super_admin_user(context.user_id) or required in get_permissions(context.user_id)):
            raise PermissionError("没有调用 MCP 工具的权限")
        from src.apps.agent.services.mcp_credentials import resolve_headers
        from src.apps.agent.services.mcp_sandbox import SandboxUnavailableError, resolve_stdio_command, run_stdio_session

        try:
            if server.transport_type == "stdio":
                # stdio 只在独立沙箱容器内执行：镜像未配置或 Docker 不可用
                # 时明确失败，绝不在面板宿主上起进程。
                command = resolve_stdio_command(server)
                receipt = run_stdio_session(command, [{
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": tool, "arguments": dict(args)},
                }])
                if receipt.get("outcome") != "success":
                    return {"outcome": "failed", "error": str(receipt.get("error") or "沙箱执行失败"), "retryable": False}
                output = _extract_stdio_result(str(receipt.get("stdout") or ""))
            else:
                output = _call_mcp_tool(server.endpoint_url, tool, dict(args), resolve_headers(server))
        except (SandboxUnavailableError, ValueError) as error:
            return {"outcome": "failed", "error": str(error), "retryable": False}
        except Exception as error:
            # 日志带 server_key/version/tool 与异常类别：SSRF 阻断与网络
            # 失败、TLS 失败、上游 4xx/5xx 在排障时是完全不同的动作。
            Log.warning(f"[Agent] MCP 调用失败 server={server_key} version={version} tool={tool} type={type(error).__name__}")
            return {"outcome": "failed", "error": "MCP 调用失败", "retryable": False}
        return {"server": server_key, "tool": tool, "result": output}

    return _invoke


def _specs_for_server(server: "AgentMcpServer") -> tuple[ToolSpec, ...]:
    """把有限声明投影为包含最终用户边界的工具集合。"""
    metadata = server.metadata if isinstance(server.metadata, dict) else {}
    declared = metadata.get("tools") if isinstance(metadata.get("tools"), list) else []
    specs: list[ToolSpec] = []
    names: set[str] = set()
    if len(declared) > 128:
        raise ValueError("MCP 工具声明过多")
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

    Returns
    -------
    int
        当前注册的 MCP 工具总数。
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
