"""集群任务批次补全任务。

节点自定时（cron/cycle/interval）任务在节点侧 APScheduler 独立执行，通过
``task:process_start/stop`` 回传；``GroupTaskResultUtil`` 逐行落审计但不建
批次、不发完成事件，导致 DAG 下游触发、失败通知、批次趋势与重叠保护
（``has_active_batch``）对 cron 任务全部失效。

节点自定时每轮触发后，新审计（start/stop）只属于本轮：批次下全部关联
审计的 ``end_time`` 到齐即为真实完成信号（下一轮审计按节点本地 timer
到点才产生，落进下一批次）。本任务由独立 scheduler 每 30s 扫描：

- 批次下全部审计到达终态 → 幂等复用 ``finalize_batch`` 聚合并发
  ``CLUSTER_TASK_RUN_FINISHED`` / ``GROUP_TASK_COMPLETED|FAILED``；
- 超过 ``BATCH_STALE_HOURS`` 仍有审计未上报 stop（节点永久失联且未走
  断线 abort） → 残留审计置超时终态后同样收敛，避免批次永久悬挂并
  挡死 ``should_skip_run`` 的活跃批次判定。

跨进程/跨重启安全：``finalize_batch`` 持行锁重读 DB 聚合，完成判定只看
终态字段，处理器重复收敛是幂等的；两个 scheduler 进程并发时行锁保证
只 finalize 一次。消息订阅者自带 per-batch 限流，DAG 订阅者按
``dag:{event_id}:{task}`` 幂等键去重，事件重复投递被下游容忍。
"""
from __future__ import annotations

import uuid as _uuid
from datetime import timedelta

from django.db import transaction
from django.utils import timezone

from src.util.logger import Log


#: 批次创建超过该时长仍未收齐节点上报即视为迟到数据不再等待；
#: 正常机器/节点网络下秒级可达，调度器重启后重扫也只按此兜底。
BATCH_STALE_HOURS = 24


def _publish_batch_events(batch) -> None:
    """按 ``finalize_batch`` 聚合结果补发集群任务完成事件。

    事件形状与 worker DAG 路径（``handlers.py::handle_run_group_task``）对齐，
    保证同一套下游订阅者（DAG 触发、失败通知、插件桥）无需区分触发来源。
    计数直接读批次聚合字段，避免二次遍历审计。
    """
    from src.apps.core.contracts.events import DomainEvent
    from src.apps.core.events.bus import default_event_bus
    from src.apps.group.events import ClusterEventTypes
    from src.util.shell_safety import shell_fingerprint

    task = batch.group_task
    ok = int(batch.ok_count or 0)
    fail = int(batch.fail_count or 0)
    success = fail == 0
    occurred = timezone.now()
    base_payload = {
        "task_uuid": str(task.uuid),
        "group_id": task.node_group_id,
        "command_fingerprint": shell_fingerprint(task.command),
        "trigger_source": batch.trigger_source,
        "execute_uuid": str(batch.uuid),
        "batch_uuid": str(batch.uuid),
        "succeeded": ok,
        "failed": fail,
        "skipped": 0,
    }
    default_event_bus.publish(DomainEvent(
        event_id=str(_uuid.uuid4()),
        event_type=ClusterEventTypes.GROUP_TASK_EXECUTED,
        occurred_at=occurred,
        actor=None,
        payload=dict(base_payload),
        aggregate_type="GroupTask",
        aggregate_id=str(task.uuid),
    ))
    default_event_bus.publish(DomainEvent(
        event_id=str(_uuid.uuid4()),
        event_type=ClusterEventTypes.CLUSTER_TASK_RUN_FINISHED,
        occurred_at=occurred,
        actor=None,
        payload={**base_payload, "success": success},
        aggregate_type="GroupTask",
        aggregate_id=str(task.uuid),
    ))
    final_event_type = (
        ClusterEventTypes.GROUP_TASK_COMPLETED
        if success
        else ClusterEventTypes.GROUP_TASK_FAILED
    )
    default_event_bus.publish(DomainEvent(
        event_id=str(_uuid.uuid4()),
        event_type=final_event_type,
        occurred_at=occurred,
        actor=None,
        payload={
            "task_uuid": str(task.uuid),
            "group_id": task.node_group_id,
            "phase": "completed",
            "batch_uuid": str(batch.uuid),
            "succeeded": ok,
            "failed": fail,
            "skipped": 0,
        },
        aggregate_type="GroupTask",
        aggregate_id=str(task.uuid),
    ))


def sweep_group_task_batches(limit: int = 200) -> int:
    """扫描 cron 触发且未完成的批次，补全聚合并发事件。

    只对 ``trigger_source="cron"`` 生效——worker/DAG 路径
    （``handle_run_group_task``）自带事件链，不重叠。幂等：``completed_at``
    已置位的批次被过滤不再处理；跨进程并发时靠 ``finalize_batch``
    的行锁保证单次生效。返回本轮完成补全的批次数。
    """
    from src.apps.group.group_task.models import GroupTaskRunBatch
    from src.apps.group.group_task.services.aggregation_service import finalize_batch

    now = timezone.now()
    stale_cutoff = now - timedelta(hours=BATCH_STALE_HOURS)
    finalized = 0
    batches = (
        GroupTaskRunBatch.objects.filter(
            trigger_source="cron",
            completed_at__isnull=True,
        )
        .select_related("group_task")
        .order_by("started_at")[:limit]
    )
    for batch in batches:
        try:
            with transaction.atomic():
                audits = batch.audits
                pending = audits.filter(end_time__isnull=True)
                if pending.exists():
                    if batch.started_at < stale_cutoff:
                        # 节点永久失联：残留审计置超时终态后再收敛。
                        pending.update(
                            end_time=now,
                            status="-1",
                            returncode=None,
                            stderr_excerpt="节点未在批次时限内上报进程退出（批次超时强制收敛）",
                        )
                    else:
                        continue
                finalize_batch(batch)
            batch.refresh_from_db()
            # 行锁 finalize 成功且批次确已标记完成才发事件，避免读到陈旧态。
            if batch.completed_at is None:
                continue
            _publish_batch_events(batch)
            finalized += 1
            Log.info(
                f"[BatchAgg] cron 批次补全: {batch.uuid} 任务={batch.group_task.name} "
                f"total={batch.total_nodes} ok={batch.ok_count} fail={batch.fail_count}"
            )
        except Exception as exc:
            Log.warning(f"[BatchAgg] cron 批次补全失败 {getattr(batch, 'uuid', '')}: {exc}")
    return finalized
