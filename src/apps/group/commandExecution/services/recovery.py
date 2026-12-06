"""集群命令执行（command.execute）半死态超时恢复。

独立 worker / 调度进程在 ``command_dispatch`` 队列上消费
``command.execute``；worker 进程崩溃/重启会让执行记录卡在非终态，前端
永远显示"待执行/执行中"且无法再中止或重试。按阶段分流：

- ``phase=pending``（``timestamp`` 超过 ``PENDING_STALE_MINUTES``）：
  调度器/worker 重启后源队列入队项丢失，或 dispatcher 在首次写库前死亡。
  活着的 dispatcher 进入 pending 后毫秒级即置 canary/running，故超过
  阈值的 pending 必为孤儿——按独立「每任务+小时桶」幂等键补投
  ``command.execute``（不复用创建侧 ``command:{uuid}``：该键在成功路径
  被 runner 幂等锁保留 24h，会吞掉恢复补投），由 worker 经 handler
  条件 claim 守卫重新派发（pending 阶段尚无节点执行，重派无重复
  副作用；与源队列残余原键项的并发重复由 handler 原子裁决）。
- ``phase=canary``（``started_at`` 超过 ``CANARY_STALE_HOURS``）或
  ``phase=running``（``started_at`` 超过 ``RUNNING_STALE_HOURS``）：
  已进入节点执行面，重派可能导致同一命令在节点上双跑（命令不必然幂
  等）——统一收敛为 ``failed``：集群命令可能在整组节点上跑数小时，
  running 阈值对齐 playbook ``PLAYBOOK_RUNNING_RECOVERY_AFTER``（6h）；
  canary 阈值从宽到 1h（金丝雀只覆盖首批少量节点，节点命令自带超时，
  正常金丝雀不会悬 1 小时）。收敛走行锁 + 非终态守卫（不动节点、
  双调度进程并发只生效一次），并按 dispatcher ``_finalize`` 同一口径
  发布审批完成 hook / ``CLUSTER_COMMAND_FAILED`` / ``task.failed``；
  用户可手动重新执行。

本任务不写引用（started_at）：引用统一由 worker 侧 handler 以条件
update 完成，避免恢复进程与 worker 进程双写同一幂等字段。
"""
from __future__ import annotations

import uuid as _uuid
from datetime import timedelta
from typing import Optional, TYPE_CHECKING

from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from src.util.logger import Log

if TYPE_CHECKING:
    from datetime import datetime

RECOVERY_QUEUE = "command_dispatch"
RECOVERY_TASK_TYPE = "command.execute"

#: 恢复补投沿用创建侧的每任务稳定幂等键（``command:{uuid}``，
#: 与 execute_service 入队同口径）：原队列项与补投项在同一幂等窗内
#: 严格收敛到一次成功消费（runner 幂等锁 24h，覆盖 10 分钟 pending
#: 阈值范围），补投不会放大重复派发。不另设桶键：桶键允许跨桶重复
#: 消费，与本任务语义不符。
#: 恢复补投使用独立的「每任务 + 小时桶」幂等键，不复用创建侧的
#: ``command:{uuid}``：该原键在成功路径被 runner 幂等锁保留 24h
#: （runner 仅在失败时释锁），若恢复补投共用原键，则 24h 窗内补投
#: 全部被幂等锁跳过，任务需等 24h 才可能重派。桶键使每小时的恢复
#: 扫描带独立键（可重试），同小时内多次扫描/多调度进程收敛到一条
#: 补投项；与源队列残余原键项的并发重复派发给 handler 的条件 claim
#: 原子裁决（见 ``handlers.handle_command_execute``）。
RECOVERY_KEY_TPL = "command-recovery:{uuid}:{bucket}"

#: 待执行（pending）超过该分钟数仍未进入执行即视为孤儿，补投重派。
PENDING_STALE_MINUTES = 10

#: 金丝雀（canary）阶段超过该小时数仍无进展即收敛为 failed。
#: 金丝雀只覆盖首批少量节点，节点命令自带超时，正常不会悬 1 小时。
CANARY_STALE_HOURS = 1

#: 执行阶段（running）超过该小时数仍无进展即收敛为 failed。
#: 集群命令可能在整组节点上跑数小时（金丝雀 + 分批并发 + 熔断），口径
#: 对齐 Playbook 恢复任务的 6 小时阈值。
RUNNING_STALE_HOURS = 6

GROUP_TIMEOUT_ABORT_REASON = (
    "执行进程在运行阶段卡死，回收任务已收敛为失败（可手动重新执行）"
)
GROUP_CANARY_ABORT_REASON = (
    "金丝雀阶段卡死超过时限，回收任务已收敛为失败（可手动重新执行）"
)


def recover_stale_command_executions(
    *,
    now: Optional["datetime"] = None,
    pending_minutes: int = PENDING_STALE_MINUTES,
    canary_hours: int = CANARY_STALE_HOURS,
    running_hours: int = RUNNING_STALE_HOURS,
    limit: int = 100,
) -> dict[str, int]:
    """扫描并恢复卡死在非终态的集群命令记录。

    返回 ``{"requeued": N, "failed": N}``。单行失败仅记日志并继续；
    跨进程并发安全靠「handler 条件引用守卫 + 行锁非终态守卫 + 每任务
    稳定幂等键」三层叠加，回收进程自身不写执行记录状态。
    """
    from src.apps.group.commandExecution.models import ClusterExecute

    moment = now or timezone.now()
    pending_cutoff = moment - timedelta(minutes=max(1, int(pending_minutes)))
    canary_cutoff = moment - timedelta(hours=max(1, int(canary_hours)))
    running_cutoff = moment - timedelta(hours=max(1, int(running_hours)))
    task_limit = max(1, min(int(limit), 500))

    stale_pending = list(
        ClusterExecute.objects.filter(
            phase="pending", timestamp__lte=pending_cutoff
        ).order_by("timestamp")[:task_limit]
    )
    stale_canary = list(
        ClusterExecute.objects.filter(
            Q(phase="canary") & Q(started_at__isnull=False)
            & Q(started_at__lte=canary_cutoff)
        ).order_by("started_at")[:task_limit]
    )
    stale_running = list(
        ClusterExecute.objects.filter(
            Q(phase="running") & Q(started_at__isnull=False)
            & Q(started_at__lte=running_cutoff)
        ).order_by("started_at")[:task_limit]
    )

    recovery_bucket = str(int(timezone.now().timestamp()) // 3600)
    requeued = 0
    for task in stale_pending:
        requeued += _requeue(task, recovery_bucket)

    # canary/running 已进入节点执行面，重派会双跑同一命令——统一收敛 failed。
    failed = 0
    for task in stale_canary:
        if _fail_stale_entered(task, expected_phase="canary"):
            failed += 1
    for task in stale_running:
        if _fail_stale_entered(task, expected_phase="running"):
            failed += 1

    if requeued or failed:
        Log.info(
            f"[CommandRecovery] 集群命令半死态恢复: 补投 {requeued} 条, "
            f"收敛 {failed} 条"
        )
    return {"requeued": requeued, "failed": failed}


def _requeue(task, recovery_bucket: str) -> bool:
    """补投单条排队卡死任务的 ``command.execute``。

    小时桶键使每轮恢复扫描带独立键（跨小时可重试），同桶内多调度进程
    /多次扫描收敛到一条补投项。消费侧由 handler 条件 claim 裁决并发。
    """
    from src.apps.workers.task_queue import TaskQueue

    try:
        TaskQueue.enqueue(
            queue=RECOVERY_QUEUE,
            task_type=RECOVERY_TASK_TYPE,
            payload={"task_uuid": str(task.uuid)},
            idempotency_key=RECOVERY_KEY_TPL.format(
                uuid=task.uuid, bucket=recovery_bucket
            ),
        )
    except Exception as exc:
        Log.warning(
            f"[CommandRecovery] 补投卡死任务失败 task={task.uuid} "
            f"({type(exc).__name__}): {exc}"
        )
        return False
    Log.info(
        f"[CommandRecovery] 补投卡死的命令执行 task={task.uuid} "
        f"phase={task.phase} created_at={task.timestamp}"
    )
    return True


def _fail_stale_entered(task, *, expected_phase: str) -> bool:
    """单行 canary/running → failed（行锁 + 非终态守卫，不动节点）。

    校验行内 phase 与候选口径一致（``expected_phase``），避免金丝雀刚
    被推进到 running 的瞬态行被按金丝雀口径误收；反之亦然。
    """
    from src.apps.group.commandExecution.models import ClusterExecute

    try:
        with transaction.atomic():
            row = (
                ClusterExecute.objects.select_for_update()
                .filter(
                    uuid=task.uuid,
                    phase__in=["pending", "canary", "running", "paused"],
                )
                .first()
            )
            if row is None or row.phase != expected_phase:
                # 用户中止/其他终态/另一个回收单元已抢先收敛，跳过。
                return False
            row.phase = "failed"
            row.completed_at = timezone.now()
            if expected_phase == "canary":
                row.abort_reason = GROUP_CANARY_ABORT_REASON
            else:
                row.abort_reason = GROUP_TIMEOUT_ABORT_REASON
            row.save(update_fields=["phase", "completed_at", "abort_reason"])
    except Exception as exc:
        Log.warning(
            f"[CommandRecovery] 卡死任务收敛失败 task={task.uuid}: {exc}"
        )
        return False
    _publish_failed_events(task)
    Log.info(
        f"[CommandRecovery] 卡死的命令执行收敛为 failed task={task.uuid} "
        f"phase={expected_phase} started_at={task.started_at}"
    )
    return True


def _publish_failed_events(task) -> None:
    """按 dispatcher ``_finalize`` 口径发布三类失败面（逐段隔离）。"""
    task_uuid = str(task.uuid)
    payload = {
        "task_uuid": task_uuid,
        "phase": "failed",
        "succeeded": int(task.succeeded or 0),
        "failed": int(task.failed or 0),
        "skipped": int(task.skipped or 0),
        "abort_reason": GROUP_TIMEOUT_ABORT_REASON,
    }
    try:
        from src.apps.core.approval.hooks import notify_approval_hook

        notify_approval_hook("on_command_complete", dict(payload))
    except Exception as exc:
        Log.warning(f"[CommandRecovery] 审批完成通知 hook 失败 task={task_uuid}: {exc}")
    try:
        from src.apps.core.contracts.events import DomainEvent
        from src.apps.core.events.bus import default_event_bus
        from src.apps.group.events import ClusterEventTypes

        default_event_bus.publish(DomainEvent(
            event_id=str(_uuid.uuid4()),
            event_type=ClusterEventTypes.CLUSTER_COMMAND_FAILED,
            occurred_at=timezone.now(),
            actor=None,
            payload=dict(payload),
            aggregate_type="ClusterExecute",
            aggregate_id=task_uuid,
        ))
    except Exception as exc:
        Log.warning(f"[CommandRecovery] 发布命令失败事件失败 task={task_uuid}: {exc}")
    try:
        from src.apps.core.events.host_publish import host_publish_plugin_event

        host_publish_plugin_event("task.failed", dict(payload))
    except Exception as exc:
        Log.warning(f"[CommandRecovery] task.failed 插件事件失败 task={task_uuid}: {exc}")
