"""``mcp.call_tool`` worker 任务：异步工具执行（高危档 + 长超时工具）。

worker 主循环是普通线程（无事件循环），handler 签名同步：复查 →
``asyncio.run(execute_call)`` → 落结果 → 返回**哨兵非 dict**。

**与 runner 的结果契约（关键）**：runner 只在 handler 返回 **dict** 时
把结果包成 ``{"status":"ok","result":<dict>}`` 再 ``persist_result``
（``apps/workers/runner.py``）。本任务的结果由 handler **自己**
``TaskQueue.set_result`` 写入统一形态（``status`` ∈ queued/running/
ok/denied/timeout/failed/error + ``scope`` + 可选 ``result``/``error``），
若再返回 dict 会被 runner 二次包裹并**覆盖**掉带 scope 的终态
（scoped TTL 与 task 查询端点的 IDOR 依赖结果里的 ``scope``）。因此这里
所有分支都返回 :data:`_DONE` 哨兵：runner 见非 dict 不再落结果，
并把 scope 从入队时种下的种子（``callbacks._enqueue_async_branch``）
merge 进 running/幂等空转的中间态。

**复查原则（worker 侧是执行前最后一道闸）**：指令下发时的门禁不能替代
这里的实时复核（凭据吊销 / 主体禁用 / 凭据降档 / 插件下线在 几十秒
窗口内都可能发生）。复核不通过的分支只落终态结果并 ``return``
（任务成功结束，**不重试**——grant 已原子消费或 scope 已失效，重试必须
拒绝）；真正可重试/未预期异常才 ``raise``，走 runner 的 DLQ + 断路器 +
幂等锁释放。

审计：与 agent 会话共享投影面（``AgentToolCall`` + ``AgentApproval``），
``metadata.mcp_client_id`` 是管理面调用记录过滤键——同一敏感通道同一条审计路。
"""
from __future__ import annotations

import asyncio

from src.apps.core.api_key.models import _RiskMax
from src.apps.mcp.constants import MAX_ERROR_TEXT_CHARS as _MAX_ERROR_TEXT
from src.apps.mcp.services.auth import McpAuthError, McpGuardPending
from src.apps.mcp.services.executor import ToolExecutionError, execute_call
from src.apps.workers.task_queue import SCOPED_RESULT_TTL_FIELD, TaskQueue, task_handler
from src.util.logger import Log

#: 队列名：全路径使用独立队列 ``mcp``（worker runtime 穷举已含）。
MCP_QUEUE = "mcp"
MCP_TASK_TYPE = "mcp.call_tool"
#: 异步任务结果保留（秒）：runner 接受 (BASE_TIMEOUT, SCOPED_MAX]=
#: (300, 86400]，24h 覆盖团队审批等待窗口，超期后 task 端点回 404。
ASYNC_RESULT_TTL = 86400

#: handler 全分支统一返回的哨兵（非 dict：runner 不再二次写结果）。
_DONE = object()


def build_result_scope(payload: dict) -> dict:
    """构造结果体的 ``scope`` 段（task 查询端点按 ``scope.client_id`` 判 IDOR）。

    入队时种一次（保证 runner 立刻能标 running 且 scoped TTL 生效），
    worker 终态 ``set_result`` 时再带一次（幂等同内容）。

    Args:
        payload: worker 任务载荷字典。

    Returns:
        包含 ``client_id``、``subject_user_id`` 与 scoped TTL 的字典。
    """
    return {
        "client_id": str(payload.get("client_id") or ""),
        "subject_user_id": int(payload.get("subject_user_id") or 0),
        SCOPED_RESULT_TTL_FIELD: ASYNC_RESULT_TTL,
    }


def _identity_from_payload(payload: dict):
    """在 worker 场景下重建 MCP 身份（不经令牌，按当前凭据状态重新派生）。

    ``scopes`` 仅作为回放事实参与复核（``checks.verify_worker_payload``）；
    执行权限基准是当前凭据 ``risk_max`` 与主体实时状态。

    Args:
        payload: worker 任务载荷字典。

    Returns:
        重建后的 ``McpAuthIdentity`` 对象。

    Raises:
        ValueError: ``client_id`` 对应的凭据不存在时抛出。
    """
    from src.apps.core.api_key.models import ApiKey

    from src.apps.mcp.services import auth as auth_service

    client_id = str(payload.get("client_id") or "")
    key = ApiKey.objects.filter(client_id=client_id).first()
    if key is None:
        raise ValueError(f"unknown client_id: {client_id}")
    scopes_raw = payload.get("token_scopes")
    if isinstance(scopes_raw, str):
        scopes = tuple(s for s in str(scopes_raw).split(" ") if s)
    elif isinstance(scopes_raw, (list, tuple)):
        scopes = tuple(str(s) for s in scopes_raw)
    else:
        scopes = ()
    token = _WorkerToken(
        jti=str(payload.get("token_jti") or ""),
        client_id=key.client_id,
        subject_user_id=int(payload.get("subject_user_id") or 0),
        username=key.subject_user.userName,
        scopes=scopes,
        is_step_up=False,
        expires_in=0,
    )
    return auth_service.McpAuthIdentity(token, str(key.risk_max or _RiskMax.WRITE))


class _WorkerToken:
    """worker 场景的 ``McpToken`` 替身（持有 scope 集合、主体信息与校验方法）。"""

    def __init__(self, *, jti: str, client_id: str, subject_user_id: int,
                 username: str, scopes: tuple, is_step_up: bool, expires_in: int) -> None:
        """初始化 worker 令牌替身。

        Args:
            jti: 原令牌 JTI 标识。
            client_id: 关联凭据的 ``client_id``。
            subject_user_id: 执行主体用户 ID。
            username: 执行主体用户名。
            scopes: 令牌回放携带的 scope 元组。
            is_step_up: 是否为 step-up 令牌。
            expires_in: 剩余有效期秒数。
        """
        self.jti = jti
        self.client_id = client_id
        self.subject_user_id = subject_user_id
        self.username = username
        self.scopes = scopes
        self.is_step_up = is_step_up
        self.expires_in = expires_in

    def has_scope(self, scope: str) -> bool:
        """判断当前替身令牌是否包含指定 scope。

        Args:
            scope: 目标 scope 字符串。

        Returns:
            包含时返回 ``True``，否则返回 ``False``。
        """
        return scope in self.scopes


def _ok_result_summary(result: object) -> str:
    """提取成功终态的结果摘要（已由 gate 脱敏，不超过 200 字符）。

    委托 core 单源助手：调用记录侧（API Key 调用记录抽屉）与
    ``mcp.tool_call`` 事件共用同一套提取规则，保证两处展示文本一致。

    Args:
        result: 工具成功返回的结果对象。

    Returns:
        截断后的结果摘要字符串。
    """
    from src.apps.core.api_key.services.result_summary import extract_result_summary

    return extract_result_summary(result)


def _emit_tool_call_event(
    *,
    request_id: str,
    payload: dict,
    client_id: str,
    tool_name: str,
    status: str,
    error_code: str,
    result_summary: str,
) -> None:
    """发布 ``mcp.tool_call`` 终态事件（尽力而为，订阅面为主体站内信通知）。

    仅 worker 异步路径发布（READ/WRITE 同步路径不经队列，终态直接返回客户端，
    不重复打扰）。载荷各字段均为已脱敏的终态事实。

    Args:
        request_id: 异步任务请求 ID。
        payload: 原始任务载荷字典。
        client_id: 发起凭据的 ``client_id``。
        tool_name: 工具名称。
        status: 任务终态字符串。
        error_code: 失败或拒绝时的错误码。
        result_summary: 已脱敏的结果摘要。
    """
    try:
        from src.apps.mcp.services.events import McpToolCallEvent, publish_tool_call_event

        publish_tool_call_event(
            event=McpToolCallEvent(
                request_id=request_id,
                client_id=client_id,
                subject_user_id=int(payload.get("subject_user_id") or 0),
                tool_name=tool_name,
                status=status,
                error_code=error_code,
                result_summary=result_summary,
            )
        )
    except Exception as exc:  # noqa: BLE001 - 事件是广播副作用，不得阻断终态
        Log.warning(f"[mcp] call_tool 终态事件发布跳过 request={request_id}: {exc}")


def _result_already_completed(request_id: str) -> bool:
    """判断同一 ``request_id`` 是否已有成功终态（幂等门控）。

    DLQ 恢复或重启重放等同幂等键重复投递时，本模块写下的 scoped 结果中若
    ``status=ok`` 即视为已完成——直接返回哨兵复用既有结果，**不二次执行工具
    副作用**（高危档另有 grant 单次消费双重兜底）。结果因 TTL 过期而消失时
    视为未命中。

    Args:
        request_id: 异步任务请求 ID。

    Returns:
        已存在成功终态时返回 ``True``，否则返回 ``False``。
    """
    try:
        existing = TaskQueue.get_result(request_id)
    except Exception:  # noqa: BLE001 - Redis 故障时放行至执行路径（复核链兜底）
        return False
    if not isinstance(existing, dict):
        return False
    return str(existing.get("status") or "") == "ok"


@task_handler(MCP_TASK_TYPE)
def handle_mcp_call_tool(payload: dict):
    """worker 入口：执行复核、并发槽控制、工具调用与 scoped 结果落盘。

    异常语义（worker 内部）：
    - 全部复核失败或执行终态：通过 ``TaskQueue.set_result`` 落盘终态并
      返回哨兵（任务正常结束，不重试、不进 DLQ）；
    - 未预期异常：向上抛出以触发 runner 重试、DLQ、断路器与幂等锁释放；
    - 并发槽满（``RateLimited``）：同样经重试指数退避等待，重试耗尽后落终态
      ``error``，等待期间不执行工具且不消费 grant。

    Args:
        payload: worker 任务载荷字典。

    Returns:
        非字典哨兵 ``_DONE``，通知 runner 不要二次包裹结果。

    Raises:
        ValueError: 载荷缺少必要字段或 ``request_id`` 不是合法 UUID 时抛出。
        RateLimited: 并发槽已满且需由 runner 退避重试时抛出。
    """
    from src.apps.mcp.services import checks

    request_id = str(payload.get("request_id") or "")
    client_id = str(payload.get("client_id") or "")
    tool_name = str(payload.get("tool_name") or "")
    if not request_id or not client_id or not tool_name:
        # 指令下发方 bug：终态由 runner 的异常路径持久化（带 scope merge）。
        raise ValueError("mcp.call_tool payload 缺 request_id/client_id/tool_name")
    import uuid as _uuid

    try:
        _uuid.UUID(request_id)
    except Exception as exc:
        raise ValueError("mcp.call_tool payload request_id 非法 UUID") from exc

    # 幂等门控：同 request_id 已有成功终态（DLQ 恢复/重启重放等重复投递）
    # 直接复用结果返回哨兵——不二次执行工具副作用；高危档还有 grant 单次
    # 消费作第二道兜底（重复投递进复核/执行必被拒）。
    if _result_already_completed(request_id):
        Log.warning(f"[mcp] call_tool 同 request_id 已成功执行，跳过重放 request={request_id}")
        return _DONE

    scope_meta = build_result_scope(payload)

    def persist_final(body: dict) -> object:
        """持久化带 ``scope`` 元数据的终态结果并发布终态域事件。

        Args:
            body: 终态结果体字典。

        Returns:
            非字典哨兵 ``_DONE``。
        """
        TaskQueue.set_result(request_id, {**body, "scope": dict(scope_meta)}, ttl=ASYNC_RESULT_TTL)
        # 终态事件（订阅=主体站内信通知）：仅成功/拒绝路径发——复核失败
        # （凭据消失/主体禁用）与 failed 分支同样送达，失败是必须可见的
        # 安全事件；不重复发（每分支一次）。
        if str(body.get("status") or "") == "ok":
            summary = _ok_result_summary(body.get("result"))
            _emit_tool_call_event(
                request_id=request_id, payload=payload, client_id=client_id,
                tool_name=tool_name, status="ok",
                error_code="", result_summary=summary,
            )
        else:
            _emit_tool_call_event(
                request_id=request_id, payload=payload, client_id=client_id,
                tool_name=tool_name, status=str(body.get("status") or ""),
                error_code=str(body.get("error") or "")[:200],
                result_summary="",
            )
        return _DONE

    # 复核：凭据 / 主体 / scope 档失效即失败关闭（不消耗 grant、不重试）。
    try:
        checks.verify_worker_payload(payload)
        rows = checks.fetch_rows_for_execution(payload)
        identity = _identity_from_payload(payload)
    except checks.CheckFailure as error:
        Log.warning(f"[mcp] call_tool 复核拒绝 request={request_id}: {error.code}")
        return persist_final({"status": "error", "error": str(error.code)[:200]})

    # 并发槽：异步执行期间由 worker 持有（边缘层对含异步调用的请求
    # 不占槽——见 asgi_router._check_throttle），finally 保证释放。
    # 槽满：raise RateLimited → runner 按可重试错误 defer（指数退避），
    # 重试耗尽落终态 error；期间不执行、不消耗 grant。
    from src.apps.core.api_key.models import ApiKey
    from src.apps.core.api_key.services import keys as _key_service

    key_row = ApiKey.objects.filter(client_id=client_id).first()
    if key_row is None:
        # 复核刚通过、凭据行却消失（并发删除）：失败关闭。
        return persist_final({"status": "error", "error": "credential_missing"})
    _cred = _key_service.Credential(
        credential_id=key_row.pk, client_id=key_row.client_id,
        key_prefix=key_row.key_prefix,
        subject_user_id=key_row.subject_user_id,
        subject_username=key_row.subject_user.userName,
        risk_max=key_row.risk_max,
        rate_limit=key_row.rate_limit,
        rate_window=key_row.rate_window_seconds,
        max_concurrent=key_row.max_concurrent,
        version=key_row.version,
    )
    cc_acquired = False

    def _acquire_slot() -> None:
        """为当前异步执行占用凭据并发槽；槽满时抛出 ``RateLimited``。"""
        nonlocal cc_acquired
        ok, _current, _wait = _key_service.acquire_concurrent(_cred, client_id)
        if not ok:
            raise _key_service.RateLimited(_wait or 5, "concurrent")
        cc_acquired = True

    try:
        _acquire_slot()
        # 执行（gate 内部 sync_to_async 在线程池跑同步 handler；当前
        # 线程无运行事件循环，asyncio.run 是 apps/workers/handlers 的先例）。
        try:
            result = asyncio.run(
                execute_call(
                    identity=identity, rows=rows, name=tool_name,
                    args=dict(payload.get("arguments") or {}),
                )
            )
        except McpGuardPending as pending:
            return persist_final({
                "status": "guard_pending",
                "guard_id": pending.guard_id,
                "confirm_url": pending.confirm_url,
            })
        except McpAuthError as error:
            # 确定性拒绝（scope / 资源范围 / step-up）：重试无法改变结果，
            # 只落终态，不进 retry → DLQ。
            return persist_final(
                {"status": "denied", "error": str(error.required_scope or "scope")[: _MAX_ERROR_TEXT]}
            )
        except ToolExecutionError as error:
            # 不可见/无实现/主体无效：同属确定性失败，不重试。
            return persist_final({"status": "error", "error": str(error.code)[: _MAX_ERROR_TEXT]})
    finally:
        if cc_acquired:
            _key_service.release_concurrent(client_id)
    outcome = str(result.outcome.value)
    payload_err = str(dict(result.payload or {}).get("error") or "")[: _MAX_ERROR_TEXT]
    if outcome == "success":
        return persist_final({"status": "ok", "result": dict(result.payload or {})})
    if outcome in ("denied", "timeout"):
        return persist_final({"status": outcome, "error": payload_err or outcome})
    return persist_final({"status": "failed", "error": payload_err or "failed"})


__all__ = ["ASYNC_RESULT_TTL", "MCP_QUEUE", "MCP_TASK_TYPE", "build_result_scope", "handle_mcp_call_tool"]
