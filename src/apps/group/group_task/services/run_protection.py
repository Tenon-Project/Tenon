"""集群定时任务运行保护：next_run 计算、skip_if_running 重叠保护与列表快照补给。

此模块提供：
- compute_next_run：根据任务执行类型计算下一次执行时间（供集群任务列表
  「下次运行」列使用）。
- get_list_meta：列表页行级纯函数补给（next_run / skip_if_running /
  latest_batch_id 的消息级预计算，避免端点内逐行外访数据库）。
- acquire_run_lock / release_run_lock：基于 Redis 的分布式重叠保护锁。
- has_active_batch：检查任务是否存在尚未完成的运行批次。
- should_skip_run：综合判断是否应跳过本次触发。
"""
from __future__ import annotations

from datetime import datetime, timedelta
from typing import Optional

from django.core.cache import cache
from django.db import transaction
from django.utils import timezone

from src.apps.group.group_task.models import GroupTask, GroupTaskRunBatch
from src.util.cache_keys import CACHE_PREFIX_GROUP_TASK_RUN_LOCK
from src.util.logger import Log

RUN_LOCK_TTL_SECONDS = 24 * 3600
DAY_NAME_TO_CRON = {
    "monday": "1",
    "tuesday": "2",
    "wednesday": "3",
    "thursday": "4",
    "friday": "5",
    "saturday": "6",
    "sunday": "0",
}


def _lock_key(task_uuid: str) -> str:
    """构建任务运行锁的缓存键。"""
    return f"{CACHE_PREFIX_GROUP_TASK_RUN_LOCK}{task_uuid}"


def acquire_run_lock(task_uuid: str, ttl: int = RUN_LOCK_TTL_SECONDS) -> bool:
    """尝试获取任务运行锁，成功返回 True 表示当前进程可以执行任务。"""
    return cache.add(_lock_key(task_uuid), "1", timeout=ttl)


def release_run_lock(task_uuid: str) -> None:
    """释放任务运行锁。"""
    cache.delete(_lock_key(task_uuid))


def has_active_batch(task: GroupTask) -> bool:
    """检查任务是否存在未完成（completed_at IS NULL）的批次。"""
    return GroupTaskRunBatch.objects.filter(
        group_task=task, completed_at__isnull=True
    ).exists()


def should_skip_run(task: GroupTask) -> bool:
    """根据 skip_if_running 字段与活跃批次/Redis 锁判断是否需要跳过本次触发。

    返回 True 表示应跳过；False 表示可以执行。
    True 时调用方不应进入实际任务派发流程。
    """
    if not task.skip_if_running:
        return False
    if has_active_batch(task):
        Log.info(f"任务正在运行中，已跳过 (task_uuid={task.uuid}, name={task.name})")
        return True
    if not acquire_run_lock(str(task.uuid)):
        Log.info(f"任务正在运行中，已跳过 (task_uuid={task.uuid}, name={task.name})")
        return True
    return False


def consume_exec_count_of_row(locked_task: GroupTask) -> bool:
    """对**已持行锁**的任务行消耗一次执行次数配额（调用方保证行锁内）。

    ``exec_count`` 是"剩余执行轮次配额"：每实际执行一轮扣减 1；扣到 0
    立即禁用任务（历史口径只判 ``<=0`` 从不递减，导致"只跑 N 次"的任务
    无限执行且永不自关闭）。不限次任务（``exec_count IS NULL``）直接放行。
    失败同样计入——限次语义是"最多跑 N 次"，与 Node 侧
    ``_check_exec_count_and_lock`` 的 ``<=0`` 禁用读取同口径。

    Returns:
        True 表示仍有剩余配额或任务不限次；False 表示配额已耗尽并已禁用。
    """
    if locked_task.exec_count is None:
        return True
    remaining = int(locked_task.exec_count) - 1
    locked_task.exec_count = remaining
    if remaining <= 0:
        locked_task.enable = False
    locked_task.save(update_fields=["exec_count", "enable"])
    if remaining <= 0:
        Log.warning(
            f"任务 {locked_task.name} 执行次数已耗尽（剩余 {remaining}），已自动禁用"
        )
    return remaining > 0


def consume_exec_count(task_uuid: str) -> bool:
    """按任务 UUID 原子消耗一次执行次数（自取行锁后委托内核）。

    Worker/DAG 触发路径的入口；节点自定时路径（``handle_task_start``
    开新批）在既有行锁事务内直接调用 :func:`consume_exec_count_of_row`，
    两条路径每次执行各扣一次，互不重叠。

    Raises:
        ValueError: 任务不存在。
    """
    with transaction.atomic():
        locked_task = (
            GroupTask.objects.select_for_update()
            .filter(uuid=task_uuid)
            .first()
        )
        if locked_task is None:
            raise ValueError(f"任务不存在: {task_uuid}")
        return consume_exec_count_of_row(locked_task)


def _compute_cycle_next_run(cycle: dict, base: Optional[datetime] = None) -> Optional[str]:
    """使用 croniter 根据周期配置计算下一次执行时间。"""
    try:
        from croniter import croniter
    except ImportError:
        Log.warning("croniter 未安装，无法计算 cycle 下次执行时间")
        return None

    time_str = cycle.get("time") or "00:00"
    week = cycle.get("week") or []
    if not week:
        return None
    try:
        hour_str, minute_str = time_str.split(":")
        hour = int(hour_str)
        minute = int(minute_str)
    except (ValueError, AttributeError):
        return None
    day_names = [DAY_NAME_TO_CRON.get(_normalize_week_token(d)) for d in week]
    day_names = [d for d in day_names if d is not None]
    if not day_names:
        return None
    cron_expr = f"{minute} {hour} * * {','.join(sorted(set(day_names), key=int))}"
    base_time = base or timezone.now()
    try:
        itr = croniter(cron_expr, base_time)
        next_time = itr.get_next(datetime)
        return next_time.isoformat()
    except (ValueError, KeyError):
        return None


def _normalize_week_token(token) -> Optional[str]:
    """周期配置里的 week 既可能是字符串名也可能是 1-7 的整数（1=monday … 7=sunday）。"""
    if isinstance(token, str):
        return token.lower() if token in DAY_NAME_TO_CRON else None
    if isinstance(token, int):
        mapping = {
            1: "monday",
            2: "tuesday",
            3: "wednesday",
            4: "thursday",
            5: "friday",
            6: "saturday",
            7: "sunday",
        }
        return mapping.get(token)
    return None


def compute_next_run(
    task: GroupTask,
    exec_cycle: Optional[dict] = None,
    *,
    interval_anchor: Optional[datetime] = None,
    no_batches: bool = False,
) -> Optional[str]:
    """根据任务类型计算下一次执行时间，返回 ISO datetime 字符串或 None。

    interval：取最后一次批次的 started_at + interval 分钟，从未运行则取 now + interval。
    cycle：使用 croniter 基于 execCycle 计算下一次匹配。
    date-time：that_time 在未来则返回该时间，否则返回 None。

    批量场景（列表页）可由调用方传入 ``interval_anchor``（批量取得的该任务
    最新批次 started_at）与 ``no_batches``（该任务确认无批次）以跳过逐行查库；
    两者均未提供时保留默认逐行查询行为。
    """
    exec_type = task.exec_type
    now = timezone.now()
    if exec_type == "interval":
        interval_minutes = task.interval
        if interval_minutes is None:
            return None
        try:
            minutes = int(interval_minutes)
        except (TypeError, ValueError):
            return None
        if interval_anchor is not None:
            anchor = interval_anchor
        elif no_batches:
            anchor = now
        else:
            last_batch = (
                GroupTaskRunBatch.objects.filter(group_task=task)
                .order_by("-started_at")
                .first()
            )
            anchor = last_batch.started_at if last_batch and last_batch.started_at else now
        return (anchor + timedelta(minutes=minutes)).isoformat()
    if exec_type == "cycle":
        return _compute_cycle_next_run(exec_cycle or {}, base=now)
    if exec_type == "date-time":
        if not task.that_time:
            return None
        target = task.that_time
        if timezone.is_naive(target):
            target = timezone.make_aware(target, timezone.get_current_timezone())
        now_for_compare = now if timezone.is_aware(now) else timezone.make_aware(now, timezone.get_current_timezone())
        if target > now_for_compare:
            return target.isoformat()
        return None
    return None


def get_list_meta(
    tasks: "list[GroupTask]",
    cycle_cache: "dict[str, dict] | None" = None,
) -> "dict[str, dict]":
    """列表页行级展示字段批量预计算（next_run / skip_if_running / latest_batch_id）。

    ``tasks`` 为当前页 GroupTask 模型实例；``cycle_cache`` 由调用方在本页范围
    内预先查得的周期配置（任务 uuid 字符串 → {time, week}），避免逐个任务再
    查周期表。函数内仅一次批量批次查询与只读计算，不跨写边界。
    返回 ``{task_uuid_str: {"next_run": ..., "skip_if_running": ...,
    "latest_batch_id": ...}}``：``next_run`` 为 ISO 字符串或 None（date-time
    已过时、cycle 无未来匹配、interval 缺配置），``latest_batch_id`` 取该任务
    最近一个已完成批次 UUID（无则 None，前端据此隐藏批次对比入口）。
    """
    task_keys = [str(t.uuid) for t in tasks]
    # 一次批量取本页任务的全部批次，按任务在内存里分别算出：
    # latest_any 与 interval_anchor——最新批次 started_at（不论 completed_at
    # 是否为 null，与 compute_next_run 默认逐行查询的第一条记录一致）；
    # latest_finished——最近一个已完成批次 UUID（前端批次差异入口标识）。
    # 空页不查库。
    latest_any_anchor: dict[str, datetime] = {}
    latest_finished_batch: dict[str, str] = {}
    if task_keys:
        all_batches = (
            GroupTaskRunBatch.objects.filter(group_task__uuid__in=task_keys)
            .order_by("-started_at")
        )
        for batch in all_batches:
            key = str(batch.group_task_id)
            latest_any_anchor.setdefault(key, batch.started_at)
            if batch.completed_at is not None:
                latest_finished_batch.setdefault(key, str(batch.uuid))
    cycle_map = cycle_cache or {}
    meta: dict[str, dict] = {}
    for task in tasks:
        key = str(task.uuid)
        meta[key] = {
            "next_run": compute_next_run(
                task,
                cycle_map.get(key) or {},
                interval_anchor=latest_any_anchor.get(key),
                no_batches=key not in latest_any_anchor,
            ),
            "skip_if_running": bool(task.skip_if_running),
            "latest_batch_id": latest_finished_batch.get(key),
        }
    return meta
