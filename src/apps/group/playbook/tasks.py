"""Playbook Worker 任务与异常恢复入口。"""
from __future__ import annotations

import asyncio
import uuid
from dataclasses import dataclass
from datetime import timedelta

from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from src.apps.group.playbook.models import PlaybookRun
from src.apps.workers.task_queue import TaskQueue
from src.util.logger import Log


PLAYBOOK_QUEUE = "playbook"
PLAYBOOK_TASK_TYPE = "playbook.run"
PLAYBOOK_RUNNING_RECOVERY_AFTER = timedelta(hours=6)


@dataclass(frozen=True)
class PlaybookWorkerPayload:
    """Worker 只接受冻结、显式校验的 Playbook 任务载荷。"""

    run_uuid: str
    approval_request_uuid: str = ""
    recovery_token: str = ""

    @classmethod
    def parse(cls, raw: object) -> "PlaybookWorkerPayload":
        """解析并严格校验原始任务载荷。

        Args:
            raw: 原始任务载荷对象。

        Returns:
            校验后的 PlaybookWorkerPayload 实例。

        Raises:
            ValueError: 载荷非字典、含未知字段、UUID 非法或 recovery_token 过长时抛出。
        """
        if not isinstance(raw, dict):
            raise ValueError("Playbook worker payload 必须是对象")
        unknown = set(raw) - {"run_uuid", "approval_request_uuid", "recovery_token"}
        if unknown:
            raise ValueError(f"Playbook worker payload 包含未知字段: {sorted(unknown)}")

        run_uuid = _validated_uuid(raw.get("run_uuid"), "run_uuid")
        approval_request_uuid = ""
        if raw.get("approval_request_uuid"):
            approval_request_uuid = _validated_uuid(
                raw.get("approval_request_uuid"),
                "approval_request_uuid",
            )
        recovery_token = str(raw.get("recovery_token") or "").strip()
        if len(recovery_token) > 128:
            raise ValueError("recovery_token 过长")
        return cls(
            run_uuid=run_uuid,
            approval_request_uuid=approval_request_uuid,
            recovery_token=recovery_token,
        )

    def to_dict(self) -> dict[str, str]:
        """导出为可入队的精简字典。

        Returns:
            仅包含已设置字段的字符串字典。
        """
        payload = {"run_uuid": self.run_uuid}
        if self.approval_request_uuid:
            payload["approval_request_uuid"] = self.approval_request_uuid
        if self.recovery_token:
            payload["recovery_token"] = self.recovery_token
        return payload


def enqueue_playbook_run(
    run_uuid: object,
    *,
    approval_request_uuid: object = "",
    recovery_token: str = "",
) -> str:
    """将已持久化的运行记录送入独立 Worker。

    Args:
        run_uuid: Playbook 运行记录 UUID。
        approval_request_uuid: 可选的 Guard 审批请求 UUID。
        recovery_token: 可选的异常恢复时间桶令牌。

    Returns:
        入队生成的任务 ID。
    """
    payload = PlaybookWorkerPayload.parse({
        "run_uuid": str(run_uuid),
        "approval_request_uuid": str(approval_request_uuid or ""),
        "recovery_token": recovery_token,
    })
    idempotency_suffix = "initial"
    if payload.approval_request_uuid:
        idempotency_suffix = f"approval:{payload.approval_request_uuid}"
    elif payload.recovery_token:
        idempotency_suffix = f"recovery:{payload.recovery_token}"
    return TaskQueue.enqueue(
        queue=PLAYBOOK_QUEUE,
        task_type=PLAYBOOK_TASK_TYPE,
        payload=payload.to_dict(),
        idempotency_key=f"playbook:{payload.run_uuid}:{idempotency_suffix}",
    )


def execute_playbook_worker(raw_payload: object) -> dict[str, object]:
    """Worker 侧执行；队列幂等锁负责排除重复任务，运行状态支持进程内重试。

    Args:
        raw_payload: Worker 队列传入的原始任务载荷。

    Returns:
        包含 success 及运行状态信息的执行结果字典。
    """
    payload = PlaybookWorkerPayload.parse(raw_payload)
    with transaction.atomic():
        run = (
            PlaybookRun.objects.select_for_update()
            .select_related("playbook", "target_group", "started_by")
            .filter(uuid=payload.run_uuid)
            .first()
        )
        if run is None:
            return {"success": False, "message": "Playbook 运行记录不存在"}
        if run.status in {"completed", "failed", "rolled_back"}:
            return {
                "success": True,
                "run_uuid": str(run.uuid),
                "status": run.status,
                "already_terminal": True,
            }
        if run.status == "blocked" and not payload.approval_request_uuid:
            return {
                "success": True,
                "run_uuid": str(run.uuid),
                "status": run.status,
                "awaiting_approval": True,
            }
        run.status = "running"
        run.completed_at = None
        run.save(update_fields=["status", "completed_at"])

    from src.apps.group.playbook.services.playbook_runner import PlaybookRunner

    result = asyncio.run(PlaybookRunner(
        run,
        approval_request_uuid=payload.approval_request_uuid,
    ).execute())
    # Playbook 完成事件：worker 是唯一执行出口，真到达任意终态才广播。
    # 缓存直接返回（already_terminal / awaiting_approval）的路径不发，
    # 避免重复投递造成下游重复收到 complete。
    if result.status != "blocked":
        _publish_playbook_complete(result)
    return {
        "success": result.status not in {"failed"},
        "run_uuid": str(result.uuid),
        "status": result.status,
    }


def _publish_playbook_complete(run: PlaybookRun) -> None:
    """向插件总线广播 playbook.complete（非阻断、worker 事务外直发）。

    worker 是 Playbook 执行的唯一出口，此处按真实终态发布一次；载荷不含
    步骤命令文本，发布失败仅记日志。

    Args:
        run: 已到达终态的 PlaybookRun 实例。
    """
    try:
        from src.apps.core.events.host_publish import host_publish_plugin_event

        host_publish_plugin_event("playbook.complete", {
            "playbook_run_uuid": str(run.uuid),
            "playbook_uuid": str(run.playbook_id),
            "target_group_id": run.target_group_id,
            "status": run.status,
        })
    except Exception as exc:
        Log.warning(f"playbook.complete 插件事件发布失败 run={run.uuid}: {exc}")


def recover_stale_playbook_runs(*, now=None, limit: int = 100) -> int:
    """补投丢失的待执行任务，并在长时间无进展后恢复中断运行。

    普通重复投递沿用稳定幂等键；只有超过六小时的 ``running`` 记录才使用
    时间桶恢复键，避免把仍在正常等待节点结果的运行并发执行两次。

    Args:
        now: 可选的当前时间戳，缺省使用 timezone.now()。
        limit: 单次恢复最大扫描记录数（限制在 1~500）。

    Returns:
        本次成功补投的任务数量。
    """
    current = now or timezone.now()
    pending_cutoff = current - timedelta(seconds=30)
    running_cutoff = current - PLAYBOOK_RUNNING_RECOVERY_AFTER
    candidates = list(
        PlaybookRun.objects.filter(
            Q(status="pending", started_at__lte=pending_cutoff)
            | Q(status="running", started_at__lte=running_cutoff)
        )
        .order_by("started_at")[: max(1, min(int(limit), 500))]
    )
    enqueued = 0
    recovery_bucket = str(int(current.timestamp()) // 3600)
    for run in candidates:
        token = recovery_bucket if run.status == "running" else ""
        try:
            enqueue_playbook_run(run.uuid, recovery_token=token)
        except Exception as exc:
            Log.warning(
                f"Playbook 恢复补投失败: run={run.uuid} error={type(exc).__name__}"
            )
            continue
        enqueued += 1

    remaining = max(0, max(1, min(int(limit), 500)) - len(candidates))
    if remaining:
        blocked_runs = list(
            PlaybookRun.objects.filter(
                status="blocked",
                started_at__lte=pending_cutoff,
            ).order_by("started_at")[:remaining]
        )
        for run in blocked_runs:
            from src.apps.core.guard.models import GuardConfirmation, GuardRequest

            approved_guard = GuardRequest.objects.filter(
                kind_id="cluster.playbook.run",
                status__in=("approved", "dispatched", "succeeded"),
                payload__run_uuid=str(run.uuid),
            ).order_by("-updated_at").first()
            if approved_guard is not None:
                try:
                    enqueue_playbook_run(
                        run.uuid,
                        approval_request_uuid=approved_guard.id,
                    )
                except Exception as exc:
                    Log.warning(
                        f"Playbook Guard 审批恢复补投失败: run={run.uuid} "
                        f"error={type(exc).__name__}"
                    )
                    continue
                enqueued += 1
                continue
            approved_confirmation = GuardConfirmation.objects.filter(
                kind_id="cluster.playbook.run",
                status__in=("confirmed", "dispatched", "succeeded"),
                payload__run_uuid=str(run.uuid),
            ).order_by("-updated_at").first()
            if approved_confirmation is not None:
                try:
                    enqueue_playbook_run(
                        run.uuid,
                        approval_request_uuid=approved_confirmation.id,
                    )
                except Exception as exc:
                    Log.warning(
                        f"Playbook Guard 确认恢复补投失败: run={run.uuid} "
                        f"error={type(exc).__name__}"
                    )
                    continue
                enqueued += 1
                continue
    return enqueued


def _validated_uuid(value: object, field: str) -> str:
    """校验并返回规范化 UUID 字符串。

    Args:
        value: 待校验的 UUID 值。
        field: 用于错误提示的字段名。

    Returns:
        规范化的 UUID 字符串。

    Raises:
        ValueError: 值不是合法 UUID 时抛出。
    """
    try:
        return str(uuid.UUID(str(value or "")))
    except (TypeError, ValueError, AttributeError) as exc:
        raise ValueError(f"{field} 必须是合法 UUID") from exc
