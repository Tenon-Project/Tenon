"""运行失败的消息、状态和事件持久化。"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime

from django.db import transaction
from django.utils import timezone

from src.apps.agent import repositories as repo
from src.apps.agent.models import AgentMessage, AgentRun, AgentSession, RunStatus


@dataclass(frozen=True)
class FailureReceipt:
    """事务提交后可投递的失败回执。"""

    sequence: int
    message: str


def record_run_failure(
    run_id: int,
    *,
    error: str,
    stale_before: datetime | None = None,
    response: str = "",
    tool_calls: list[dict[str, object]] | None = None,
    text_segments: list[str] | None = None,
) -> FailureReceipt | None:
    """原子保存失败状态、部分回答和消息；终态运行不重复推进。

    失败事实以「助手消息 + 运行状态」表达，不再单独写事件行：前端从消息
    的 `metadata.run_status` 与运行状态就能收敛界面（原事件行与这条消息
    是同刻同事实的重复存储）。

    Args:
        run_id: 运行主键。
        error: 错误说明。
        response: 已累积的部分回答。
        tool_calls: 失败前已完成的工具调用记录。落进消息的内联结构——否则失败一轮的
            工具卡在实时流里出现过、刷新后就凭空消失（成功/取消路径都会落，
            失败路径漏落会造成两条时间线不一致）。
        text_segments: 按工具调用切好的正文段；供历史投影把工具卡放回调用处。

    Returns:
        FailureReceipt | None：回执（序号为消息 `seq`）；运行不存在或已是终态时返回 None。
    """
    session_id = AgentRun.objects.filter(pk=run_id).values_list("session_id", flat=True).first()
    if session_id is None:
        return None
    with transaction.atomic():
        session = AgentSession.objects.select_for_update().filter(pk=session_id).first()
        if session is None:
            return None
        run = AgentRun.objects.select_for_update().filter(pk=run_id, session_id=session_id).first()
        if run is None or run.status not in (RunStatus.QUEUED, RunStatus.RUNNING, RunStatus.WAITING_APPROVAL):
            return None
        delegated_queue = run.status == RunStatus.QUEUED and bool(run.metadata.get("mcp_key_id"))
        if stale_before is not None and (run.updated_at >= stale_before or (run.status != RunStatus.RUNNING and not delegated_queue)):
            return None
        completed_at = timezone.now()
        message = str(error or "")
        metadata: dict[str, object] = {
            "run_status": "failed",
            "run_error": message,
            "run_started_at": run.started_at.isoformat() if run.started_at else "",
            "run_completed_at": completed_at.isoformat(),
        }
        if text_segments:
            metadata["text_segments"] = text_segments
        existing = AgentMessage.objects.filter(run_id=run_id, role="assistant", tool_calls__isnull=True).order_by("-seq").first()
        if existing is None:
            record = repo.append_message(
                session_id, role="assistant", content=response, run_id=run_id,
                tool_calls=tool_calls or None,
                metadata=metadata, idempotency_key=f"run-failure:{run_id}",
            )
            sequence = int(record.seq or 0)
        else:
            existing.metadata = {**existing.metadata, **metadata}
            existing.content_redacted = existing.content_redacted or response
            existing.tool_calls = tool_calls or None
            existing.save(update_fields=["metadata", "content_redacted", "tool_calls"])
            sequence = int(existing.seq or 0)
        if stale_before is not None:
            run.metadata = {**run.metadata, "interrupted": True}
        run.status = RunStatus.FAILED
        run.error_message = message
        run.completed_at = completed_at
        run.version += 1
        run.save(update_fields=["status", "error_message", "completed_at", "version", "updated_at", "metadata"])
        return FailureReceipt(sequence=sequence, message=message)
