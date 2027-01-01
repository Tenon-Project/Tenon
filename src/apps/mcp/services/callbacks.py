"""MCP 协议层——低层 ``Server`` 回调（tools/list + tools/call）。

HTTP 级门禁（401/403/413/405 + WWW-Authenticate）由 ``asgi_router.McpHttpRouter``
在协议入口前拦截；本层是协议内收口：

- 回调从 :func:`apps.mcp.services.auth.get_current_identity` 读身份
  （router 在 ``await manager.handle_request`` 前写入 contextvar；SDK 无状态
  模式在同一 anyio task group 派生子任务，contextvar 被继承）；
- ``tools/list``：按 token 档过滤目录（防枚举）；
- ``tools/call``：
  - 秒级工具（READ/WRITE 且 ``spec.timeout ≤ SYNC_INLINE_SECONDS``）→
    ``executor.execute_call`` 同步执行（gate 统一 schema/超时/审计）；
  - 高危档（DANGER/SYSTEM）或长超时 → ``TaskQueue.enqueue("mcp.call_tool",
    idempotency_key=request_id)`` 异步，立即返回
    ``{"type":"async_task","task_id"}``（HTTP 路径零长任务）；
- 结果归一为 :class:`mcp_types.CallToolResult`：``ExecutionResult.payload``
  经 ``sanitize_payload`` + 截断后放入 TextContent（JSON）；DENIED/TIMEOUT/
  FAILED → ``is_error=True``（客户端 LLM 可据此决策，重放由 grant/审计双闸拦）。

身份链：token(认证) → scope(授权) → ToolGrant(高危一跳一授权) → gate(执行)。
本层不信任 JSON-RPC 参数里的任何身份字段。
"""
from __future__ import annotations

import json
from typing import Mapping

import mcp_types as types
from asgiref.sync import sync_to_async
from src.util.async_utils import owned_database_sync_to_async

from src.apps.agent.tools.base import ToolOutcome
from src.apps.agent.prompt_templates import TOOL_MESSAGES
from src.apps.agent.services.tool_feedback import feedback_message, model_feedback
from src.apps.agent.tools.gate import ExecutionResult, ToolArgumentError, validate_arguments
from src.apps.mcp.constants import MAX_ERROR_TEXT_CHARS as _MAX_ERROR_TEXT
from src.apps.mcp.services import catalog as catalog_service
from src.apps.mcp.services.auth import (
    McpAuthError,
    McpGuardPending,
    get_current_identity,
)
from src.apps.mcp.services.executor import (
    ToolExecutionError,
    execute_call,
    needs_async_execution,
    reject_mcp_arguments,
)
from src.apps.core.api_key.models import _RiskMax
from src.util.logger import Log

#: 工具结果 TextContent 截断上限（字符）：MCP 客户端上下文预算友好。
_MAX_RESULT_CHARS = 16000
#: 异步任务结果提示：客户端据此轮询 GET /api/mcp/task?task_id=。
_ASYNC_HINT = TOOL_MESSAGES["async_hint"]


def _result_text(result: ExecutionResult) -> str:
    """将 ``ExecutionResult.payload`` 转为客户端可读 JSON 文本（含截断）。

    Args:
        result: 工具门禁返回的执行结果对象。

    Returns:
        序列化并按上限截断后的 JSON 字符串。
    """
    payload: Mapping[str, object] = dict(result.payload or {})
    try:
        text = json.dumps(payload, ensure_ascii=False, default=str)
    except (TypeError, ValueError, OverflowError) as exc:
        text = json.dumps({"error": f"结果序列化失败: {type(exc).__name__}"}, ensure_ascii=False)
    if len(text) > _MAX_RESULT_CHARS:
        text = text[:_MAX_RESULT_CHARS] + "...[truncated]"
    return text


def _ok_result(result: ExecutionResult) -> types.CallToolResult:
    """构造成功态 ``CallToolResult``。

    Args:
        result: 工具门禁返回的成功执行结果。

    Returns:
        ``is_error=False`` 的 MCP 工具调用结果。
    """
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=_result_text(result))],
        is_error=False,
    )


def _tool_failure(name: str, payload: Mapping, outcome: str) -> types.CallToolResult:
    message = feedback_message(model_feedback(name, payload, status=outcome))
    return types.CallToolResult(content=[types.TextContent(type="text", text=message)], is_error=True)


def _error_result(message: str, *, code: str) -> types.CallToolResult:
    """构造协议层错误结果（JSON-RPC 200 配合 ``is_error=True``）。

    与 router 层 HTTP 403 双轨：router 层是 MCP 规范主渠道（``WWW-Authenticate``），
    本层是同一请求在协议内到达时的兜底（例如 grant 恰好在两检查间过期）。
    content 中携带结构化 JSON，客户端或 LLM 可据此读取 ``code`` 决策重授权。

    Args:
        message: 错误详情文本。
        code: 机器可读错误码。

    Returns:
        ``is_error=True`` 的 MCP 工具调用结果。
    """
    body = json.dumps(
        {"error": code, "message": str(message)[: _MAX_ERROR_TEXT]},
        ensure_ascii=False,
    )
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=body)],
        is_error=True,
    )


def _guard_pending_result(pending: McpGuardPending) -> types.CallToolResult:
    """构造团队审批待处理的结构化 ``guard_pending`` 结果（不返回 403）。

    Args:
        pending: 携带审批单 ID 与轮询任务 ID 的挂起异常。

    Returns:
        ``is_error=False`` 的 MCP 工具调用结果。
    """
    payload: dict[str, object] = {
        "status": "guard_pending",
        "guard_id": pending.guard_id,
        "confirm_url": pending.confirm_url,
        "hint": TOOL_MESSAGES["guard_hint"],
    }
    if pending.request_id:
        payload["type"] = "async_task"
        payload["task_id"] = pending.request_id
    body = json.dumps(payload, ensure_ascii=False)
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=body)],
        is_error=False,
    )


def _async_result(task_id: str) -> types.CallToolResult:
    """构造异步任务已入队的 MCP 工具调用结果。

    Args:
        task_id: 入队后的任务查询 ID。

    Returns:
        包含 ``async_task`` 与轮询提示的结果对象。
    """
    body = json.dumps(
        {"type": "async_task", "task_id": task_id, "hint": _ASYNC_HINT},
        ensure_ascii=False,
    )
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=body)],
        is_error=False,
    )


async def _on_list_tools(context: object, params: object) -> types.ListToolsResult:
    """处理 ``tools/list`` 回调，按当前令牌档位过滤目录（防枚举）。

    Args:
        context: SDK 传入的请求上下文。
        params: SDK 传入的列表请求参数。

    Returns:
        当前身份可见的工具列表结果；无身份时返回空列表。
    """
    identity = get_current_identity()
    if identity is None:
        # router 已 401；这里是防御性空目录（协议层绝不阻塞在身份上）。
        return types.ListToolsResult(tools=[])

    def _rows():
        """在工作线程内读取当前身份对应的缓存目录。

        Returns:
            可见的 ``McpTool`` 投影元组。
        """
        return catalog_service.cached_list_tools(
            subject_user_id=identity.subject_user_id,
            token_level=identity.risk_level,
            risk_max_level=_RiskMax.level(identity.risk_max),
        )

    rows = await owned_database_sync_to_async(_rows, thread_sensitive=False)()
    tools = [
        types.Tool(
            name=row.name,
            description=row.description,
            input_schema=dict(row.input_schema or {"type": "object"}),
        )
        for row in rows
    ]
    return types.ListToolsResult(tools=tools)


async def _run_sync_branch(
    *,
    identity,
    name: str,
    args: Mapping[str, object],
) -> types.CallToolResult:
    """执行 READ/WRITE 秒级同步分支（gate 内统一 schema 校验/超时/审计）。

    Args:
        identity: 当前请求的 MCP 认证身份。
        name: 工具名称。
        args: 工具调用参数字典。

    Returns:
        归一后的 MCP ``CallToolResult``。
    """
    def _rows():
        """在工作线程内读取当前身份对应的缓存目录。

        Returns:
            可见的 ``McpTool`` 投影元组。
        """
        return catalog_service.cached_list_tools(
            subject_user_id=identity.subject_user_id,
            token_level=identity.risk_level,
            risk_max_level=_RiskMax.level(identity.risk_max),
        )

    rows = await owned_database_sync_to_async(_rows, thread_sensitive=False)()
    tool_name = str(name or "").strip()
    spec_row = catalog_service.find_tool_row(rows, tool_name)
    if spec_row is None:
        # 防枚举：低档 token 看不到高档工具 → 与"不存在"同形（404 语义）。
        return _error_result(TOOL_MESSAGES["tool_not_found"], code="tool_not_found")
    # 执行：scope / grant / 主体门禁在 executor.prepare 内原子收口，这里
    # 只做错误码映射。
    try:
        result = await execute_call(identity=identity, rows=rows, name=tool_name, args=dict(args or {}))
    except McpGuardPending as pending:
        return _guard_pending_result(pending)
    except McpAuthError as error:
        return _error_result(
            TOOL_MESSAGES["scope"].format(scope=error.required_scope or spec_row.required_scope),
            code="insufficient_scope",
        )
    except ToolExecutionError as error:
        return _error_result(TOOL_MESSAGES.get(error.code, TOOL_MESSAGES["internal"]), code=error.code)
    if result.outcome is ToolOutcome.SUCCESS:
        return _ok_result(result)
    return _tool_failure(tool_name, result.payload, result.outcome.value)


async def _enqueue_async_branch(
    *,
    identity,
    name: str,
    args: Mapping[str, object],
) -> types.CallToolResult:
    """将 DANGER/SYSTEM 或长超时工具投递至 ``TaskQueue`` 异步执行。

    worker 侧在执行前复核凭据与主体状态，再原子消费 grant 并调用工具。

    Args:
        identity: 当前请求的 MCP 认证身份。
        name: 工具名称。
        args: 工具调用参数字典。

    Returns:
        包含 ``async_task`` 与 ``task_id`` 的 MCP 调用结果。
    """
    import uuid as _uuid

    from src.apps.mcp.services import tasks as mcp_tasks
    from src.apps.workers.task_queue import TaskQueue

    tool_name = str(name or "").strip()
    rows = await owned_database_sync_to_async(catalog_service.cached_list_tools, thread_sensitive=False)(
        subject_user_id=identity.subject_user_id, token_level=identity.risk_level,
        risk_max_level=_RiskMax.level(identity.risk_max),
    )
    found = catalog_service.lookup_tool(tool_name)
    if not found or catalog_service.find_tool_row(rows, tool_name) is None:
        return _error_result(TOOL_MESSAGES["tool_not_found"], code="tool_not_found")
    try:
        validate_arguments(found.spec, args)
    except ToolArgumentError as error:
        rejected = await reject_mcp_arguments(identity, found.spec, args, error)
        return _tool_failure(tool_name, rejected.payload, "failed")

    request_id = str(_uuid.uuid4())
    payload = {
        "request_id": request_id,
        "client_id": identity.client_id,
        "subject_user_id": identity.subject_user_id,
        "tool_name": tool_name,
        "arguments": dict(args or {}),
        "token_jti": identity.token.jti,
        "token_scopes": list(identity.token.scopes),
        "risk_max": identity.risk_max,
    }
    # 入队前先种下 scope 种子：runner 见 scope 即标 running + 按 scoped TTL
    # 延保留期；worker 终态再带一次同内容 scope（幂等），task 查询端点按
    # scope.client_id 判 IDOR。
    scope_seed = mcp_tasks.build_result_scope(payload)

    def _enqueue():
        """写入带 scope 种子的排队状态并投递异步任务。

        Returns:
            入队返回的任务 ID。
        """
        TaskQueue.set_result(
            request_id,
            {"status": "queued", "scope": scope_seed},
            ttl=mcp_tasks.ASYNC_RESULT_TTL,
        )
        return TaskQueue.enqueue(
            mcp_tasks.MCP_QUEUE,
            mcp_tasks.MCP_TASK_TYPE,
            payload,
            task_id=request_id,
            idempotency_key=f"mcp:{request_id}",
        )

    task_id = await sync_to_async(_enqueue, thread_sensitive=False)()
    return _async_result(str(task_id))


async def _on_call_tool(context: object, params: object) -> types.CallToolResult:
    """处理 ``tools/call`` 回调：校验身份后按同步/异步分路并归一结果。

    Args:
        context: SDK 传入的请求上下文。
        params: SDK 传入的工具调用参数对象。

    Returns:
        归一后的 MCP ``CallToolResult``。
    """
    identity = get_current_identity()
    if identity is None:
        return _error_result(TOOL_MESSAGES["unauthenticated"], code="unauthenticated")
    params = params if isinstance(params, types.CallToolRequestParams) else None
    if params is None:
        return _error_result(TOOL_MESSAGES["invalid_params"], code="invalid_params")
    name = str(params.name or "")
    raw_args = params.arguments if isinstance(params.arguments, dict) else None
    if raw_args is None:
        raw_args = {}
    try:
        if needs_async_execution(name):
            return await _enqueue_async_branch(
                identity=identity, name=name, args=dict(raw_args)
            )
        return await _run_sync_branch(identity=identity, name=name, args=dict(raw_args))
    except McpGuardPending as pending:
        return _guard_pending_result(pending)
    except McpAuthError as error:
        return _error_result(
            TOOL_MESSAGES["scope"].format(scope=error.required_scope or "-"), code="insufficient_scope"
        )
    except ToolExecutionError as error:
        return _error_result(TOOL_MESSAGES.get(error.code, TOOL_MESSAGES["internal"]), code=error.code)
    except Exception as error:  # noqa: BLE001 - 协议层必须返回结果而非炸断连接
        Log.error(f"[mcp] tools/call 非预期异常 tool={name}: {type(error).__name__}: {error}")
        return _error_result(TOOL_MESSAGES["internal"], code="internal")


def build_server() -> "object":
    """构造低层 MCP Server 实例（无状态模式由 manager 配置）。

    Returns:
        已绑定 ``tools/list`` 与 ``tools/call`` 回调的低层 ``Server`` 实例。
    """
    from mcp.server.lowlevel import Server

    return Server(
        catalog_service.SERVER_NAME,
        instructions=catalog_service.SERVER_INSTRUCTIONS,
        on_list_tools=_on_list_tools,
        on_call_tool=_on_call_tool,
    )
