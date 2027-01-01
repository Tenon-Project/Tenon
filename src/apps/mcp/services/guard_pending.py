"""MCP 团队审批挂起后的恢复执行。

MCP 工具调用进入 Guard 团队审批时，原 HTTP 请求不能一直阻塞：上层返回
``guard_pending``，客户端轮询 MCP task 结果。审批通过后由 ``agent.tool.call``
的 Guard 执行器调用这里。原始调用参数在短 TTL 的受控缓存中保存（与异步
任务队列同一信任域，不对外暴露），恢复前重新校验凭据档位、主体状态与工具
可达性，任一失效即失败关闭。
"""
from __future__ import annotations

import asyncio
import hashlib
import json

from django.core.cache import cache

from src.apps.core.api_key.models import _RiskMax
from src.apps.mcp.services import catalog as catalog_service
from src.apps.mcp.services.auth import McpGuardPending, required_scope_for, scope_not_met
from src.util.cache_keys import CACHE_PREFIX_MCP_GUARD_PENDING, CACHE_TTL_MCP_GUARD_PENDING
from src.util.logger import Log


def compute_mcp_args_digest(arguments) -> str:
    """按 MCP 编排层统一口径计算调用参数 SHA-256 摘要。

    Args:
        arguments: 工具调用参数映射。

    Returns:
        归一化 JSON 序列化后的十六进制 SHA-256 摘要。
    """
    return hashlib.sha256(
        json.dumps(
            dict(arguments or {}),
            sort_keys=True,
            separators=(",", ":"),
            default=str,
        ).encode("utf-8")
    ).hexdigest()


def _key(guard_id: str) -> str:
    """生成挂起审批恢复上下文的缓存键。

    Args:
        guard_id: Guard 审批单 ID。

    Returns:
        带模块前缀的缓存键。
    """
    return f"{CACHE_PREFIX_MCP_GUARD_PENDING}{guard_id}"


def store_pending_call(record: dict[str, object]) -> None:
    """保存待审批调用的恢复上下文（按 ``guard_id`` 绑定）。

    同时把 MCP task 结果种为 ``guard_pending``：同步路径的客户端只会拿到
    ``task_id``，审批通过后由恢复执行覆盖为终态。

    Args:
        record: 待保存的恢复上下文字典。
    """
    guard_id = str(record.get("guard_id") or "")
    if not guard_id:
        return
    cache.set(_key(guard_id), dict(record), CACHE_TTL_MCP_GUARD_PENDING)
    from src.apps.mcp.services import tasks as mcp_tasks
    from src.apps.workers.task_queue import TaskQueue

    request_id = str(record.get("request_id") or "")
    if not request_id:
        return
    try:
        TaskQueue.set_result(
            request_id,
            {
                "status": "guard_pending",
                "guard_id": guard_id,
                "confirm_url": f"/guard?request={guard_id}",
                "scope": mcp_tasks.build_result_scope(record),
            },
            ttl=mcp_tasks.ASYNC_RESULT_TTL,
        )
    except Exception as exc:  # noqa: BLE001 - 结果种子失败不阻断审批单
        Log.warning(f"[mcp] guard_pending 结果种子失败 request={request_id}: {exc}")


def load_pending_call(guard_id: str) -> dict[str, object] | None:
    """读取待审批调用上下文；缺失或过期返回 ``None``。

    Args:
        guard_id: Guard 审批单 ID。

    Returns:
        恢复上下文字典的副本；不存在时返回 ``None``。
    """
    value = cache.get(_key(guard_id))
    return dict(value) if isinstance(value, dict) else None


def discard_pending_call(guard_id: str) -> None:
    """删除恢复上下文（成功或进入终态后调用）。

    Args:
        guard_id: Guard 审批单 ID。
    """
    cache.delete(_key(guard_id))


def _persist_result(record: dict[str, object], body: dict[str, object]) -> None:
    """将恢复执行终态写入 MCP task 结果（供客户端轮询）。

    Args:
        record: 挂起调用的恢复上下文字典。
        body: 待写入的终态结果字典。
    """
    from src.apps.mcp.services import tasks as mcp_tasks
    from src.apps.workers.task_queue import TaskQueue

    request_id = str(record.get("request_id") or "")
    if not request_id:
        return
    try:
        TaskQueue.set_result(
            request_id,
            {
                **body,
                "scope": mcp_tasks.build_result_scope(record),
            },
            ttl=mcp_tasks.ASYNC_RESULT_TTL,
        )
    except Exception as exc:  # noqa: BLE001 - 结果写入失败不得阻断审批终态
        Log.warning(f"[mcp] 恢复结果写入失败 request={request_id}: {exc}")


def fail_pending_call(guard_id: str, status: str, error: str) -> None:
    """审批被拒、取消或过期时将挂起调用收敛为终态并清理上下文。

    Args:
        guard_id: Guard 审批单 ID。
        status: 目标终态名称。
        error: 错误摘要文本。
    """
    record = load_pending_call(guard_id)
    if record is None:
        return
    _persist_result(
        record,
        {"status": status, "error": str(error)[:200]},
    )
    discard_pending_call(guard_id)


def _approval_resumable(approval_id: int) -> bool:
    """确认挂起审批仍处于可恢复状态，不推进状态机。

    Args:
        approval_id: ``AgentApproval`` 主键 ID。

    Returns:
        审批记录处于 ``PENDING`` 或 ``APPROVED`` 时返回 ``True``。
    """
    from src.apps.agent.models import AgentApproval, ApprovalStatus

    return AgentApproval.objects.filter(
        pk=approval_id,
        status__in=(ApprovalStatus.PENDING, ApprovalStatus.APPROVED),
    ).exists()


def _approve_record(approval_id: int) -> bool:
    """将挂起的 ``AgentApproval`` 推进为 ``APPROVED``（幂等）。

    Args:
        approval_id: ``AgentApproval`` 主键 ID。

    Returns:
        推进成功或已处于 ``APPROVED`` 时返回 ``True``，否则返回 ``False``。
    """
    from src.apps.agent.models import AgentApproval, ApprovalStatus

    row = AgentApproval.objects.filter(pk=approval_id).first()
    if row is None or row.status not in {ApprovalStatus.PENDING, ApprovalStatus.APPROVED}:
        return False
    if row.status == ApprovalStatus.PENDING:
        AgentApproval.objects.filter(pk=approval_id, status=ApprovalStatus.PENDING).update(
            status=ApprovalStatus.APPROVED,
            otp_verified=True,
        )
    return True


def resume_pending_call(guard_id: str) -> dict[str, object]:
    """审批通过后恢复执行挂起的 MCP 工具调用。

    Args:
        guard_id: Guard 审批单 ID。

    Returns:
        字典结果，其中 ``ok`` 表示工具是否成功执行，``status`` 为终态语义，
        供 Guard 执行器结果与 MCP task 结果共同使用。
    """
    record = load_pending_call(guard_id)
    if record is None:
        return {"ok": False, "status": "failed", "error": "pending_call_missing"}
    approval_id = int(record.get("approval_id") or 0)
    if approval_id <= 0 or not _approval_resumable(approval_id):
        return _fail(record, guard_id, "approval_missing")

    from src.apps.mcp.services import tasks as mcp_tasks

    payload = {
        "request_id": str(record.get("request_id") or ""),
        "client_id": str(record.get("client_id") or ""),
        "subject_user_id": int(record.get("subject_user_id") or 0),
        "token_jti": str(record.get("token_jti") or ""),
        "token_scopes": list(record.get("token_scopes") or ()),
        "tool_name": str(record.get("tool_name") or ""),
        "arguments": dict(record.get("arguments") or {}),  # type: ignore[arg-type]
    }
    from src.apps.core.guard.models import GuardRequest

    approved_request = GuardRequest.objects.filter(id=guard_id).first()
    if approved_request is None:
        return _fail(record, guard_id, "guard_request_missing")
    approved_payload = dict(approved_request.payload or {})
    if (
        str(approved_payload.get("tool_name") or "") != payload["tool_name"]
        or str(approved_payload.get("args_digest") or "")
        != compute_mcp_args_digest(payload["arguments"])
    ):
        Log.warning(f"[mcp] 恢复调用参数与审批快照不一致 guard={guard_id}")
        return _fail(record, guard_id, "args_mismatch")

    from src.apps.mcp.services import checks

    try:
        checks.verify_worker_payload(payload)
        rows = checks.fetch_rows_for_execution(payload)
        identity = mcp_tasks._identity_from_payload(payload)
    except checks.CheckFailure as error:
        Log.warning(f"[mcp] 恢复调用复核拒绝 guard={guard_id}: {error.code}")
        return _fail(record, guard_id, str(error.code))
    except Exception as exc:  # noqa: BLE001 - 凭据失效即失败关闭
        Log.warning(f"[mcp] 恢复调用凭据校验失败 guard={guard_id}: {exc}")
        return _fail(record, guard_id, "credential_invalid")

    from src.apps.mcp.services.executor import ToolExecutionError, execute_call

    try:
        row = catalog_service.find_tool_row(rows, payload["tool_name"])
        if row is None:
            return _fail(record, guard_id, "tool_not_found")
        required = required_scope_for(row.risk_level, bool(row.requires_approval))
        if scope_not_met(identity, required) or _RiskMax.level(row.risk_level) > _RiskMax.level(
            identity.risk_max
        ):
            return _fail(record, guard_id, "insufficient_scope")
        # 所有恢复前校验通过后才推进本地审批，避免校验失败遗留 APPROVED。
        if not _approve_record(approval_id):
            return _fail(record, guard_id, "approval_missing")
        result = asyncio.run(
            execute_call(
                identity=identity,
                rows=rows,
                name=str(payload["tool_name"]),
                args=dict(payload["arguments"]),
                resume_approval_id=approval_id,
                request_id=str(payload["request_id"]),
            )
        )
    except ToolExecutionError as exc:
        return _fail(record, guard_id, exc.code)
    except McpGuardPending:
        # 恢复路径不应再次进入审批；若策略在恢复期间变化，失败关闭。
        return _fail(record, guard_id, "guard_required_again")
    except Exception as exc:  # noqa: BLE001 - 恢复执行异常收敛为失败
        Log.error(f"[mcp] 恢复执行异常 guard={guard_id}: {type(exc).__name__}: {exc}")
        return _fail(record, guard_id, "resume_failed")

    outcome = str(result.outcome.value)
    if outcome == "success":
        _persist_result(record, {"status": "ok", "result": dict(result.payload or {})})
        discard_pending_call(guard_id)
        return {"ok": True, "status": "succeeded"}
    status = outcome if outcome in {"denied", "timeout"} else "failed"
    from src.apps.agent.services.tool_feedback import feedback_message, model_feedback

    feedback = model_feedback(str(payload["tool_name"]), result.payload, status=status)
    error = feedback["error_code"]
    _persist_result(record, {"status": status, "error": error, "message": feedback_message(feedback)})
    discard_pending_call(guard_id)
    return {"ok": False, "status": failure_status(status), "error": error}


def _fail(record: dict[str, object], guard_id: str, error: str) -> dict[str, object]:
    """将挂起调用收敛为失败终态并清理恢复上下文。

    Args:
        record: 挂起调用的恢复上下文字典。
        guard_id: Guard 审批单 ID。
        error: 失败错误码或摘要文本。

    Returns:
        供 Guard 执行器消费的失败结果字典。
    """
    _persist_result(record, {"status": "failed", "error": str(error)[:200]})
    discard_pending_call(guard_id)
    return {"ok": False, "status": "failed", "error": str(error)}


def failure_status(status: str) -> str:
    """将工具终态映射为 Guard 执行器状态。

    Args:
        status: 工具执行终态名称。

    Returns:
        ``denied``/``timeout`` 原样返回，其余映射为 ``failed``。
    """
    return "failed" if status not in {"denied", "timeout"} else status


__all__ = [
    "discard_pending_call",
    "fail_pending_call",
    "failure_status",
    "load_pending_call",
    "resume_pending_call",
    "store_pending_call",
]
