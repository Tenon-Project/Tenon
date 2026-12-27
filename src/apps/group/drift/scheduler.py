"""漂移检测调度入口。"""
from __future__ import annotations

from datetime import timedelta

from django.db.models import Max
from django.utils import timezone

from src.apps.core.audit.actions import write_registered_audit
from src.apps.group.drift.models import DriftProfile, DriftRun, DriftRunNodeStatus
from src.apps.group.drift.services.drift_service import DriftService, _update_run_counters
from src.apps.user_manager.models import User
from src.util.logger import Log


ACTIVE_RUN_STATUSES = (
    DriftRun.Status.PENDING,
    DriftRun.Status.DISPATCHED,
    DriftRun.Status.COLLECTING,
)


def run_due_drift_profiles(*, now=None, limit: int = 100) -> int:
    """触发已到期的漂移检测配置。

    调度器只负责挑选到期配置并调用 ``DriftService``；实际检测仍通过后台任务队列执行。

    Args:
        now: 判定到期所用的当前时间，为空时取系统当前时间
        limit: 单轮扫描的最大配置数量，最小按 1 处理

    Returns:
        本轮成功触发的漂移检测配置数量
    """
    now = now or timezone.now()
    triggered = 0

    profiles = (
        DriftProfile.objects
        .filter(enabled=True)
        .select_related("created_by")
        .prefetch_related("probes")
        .annotate(last_started_at=Max("runs__started_at"))
        .order_by("created_at")[: max(1, limit)]
    )

    for profile in profiles:
        actor = profile.created_by
        used_fallback = False
        if actor is None or actor.disable:
            # 回退到管理员 (id=1)
            Log.warning(
                f"[DriftScheduler] profile {profile.uuid} 创建者不可用"
                f"（created_by={'null' if actor is None else f'id={actor.id},disabled'}），"
                "尝试回退到管理员账户"
            )
            admin_user = User.objects.filter(id=1).first()
            if admin_user is None:
                Log.error(
                    f"[DriftScheduler] profile {profile.uuid} 跳过："
                    "管理员账户(id=1)不存在，此为严重配置错误"
                )
                continue
            if admin_user.disable:
                Log.error(
                    f"[DriftScheduler] profile {profile.uuid} 跳过："
                    "管理员账户(id=1)已禁用，此为严重配置错误，漂移检测无法继续执行"
                )
                continue
            actor = admin_user
            used_fallback = True
            Log.warning(
                f"[DriftScheduler] profile {profile.uuid} 使用管理员回退执行者 id={actor.id}"
            )
        if not profile.probes.exists():
            Log.debug(f"[DriftScheduler] profile {profile.uuid} skipped: no probes")
            continue
        if DriftRun.objects.filter(profile=profile, status__in=ACTIVE_RUN_STATUSES).exists():
            continue

        interval_minutes = max(1, int(profile.interval_minutes or 1))
        last_started_at = profile.last_started_at
        if last_started_at and last_started_at > now - timedelta(minutes=interval_minutes):
            continue

        try:
            DriftService.start_run(profile=profile, actor=actor)
            triggered += 1
            if used_fallback:
                write_registered_audit(
                    action_id="drift.scheduler.fallback_actor",
                    actor=actor,
                    content=f"漂移检测配置 {profile.uuid} 创建者不可用，使用管理员回退执行者 id={actor.id}",
                    group=profile.group,
                    payload={
                        "profile_uuid": str(profile.uuid),
                        "actor_id": actor.id,
                    },
                )
        except Exception as exc:
            Log.error(f"[DriftScheduler] profile {profile.uuid} trigger failed: {exc}")

    return triggered


def sweep_stale_drift_runs(*, now=None) -> int:
    """扫描超时的漂移检测节点状态并标记为超时。

    查找所有处于等待中且预计完成时间早于当前时间的 ``DriftRunNodeStatus`` 记录，
    将其标记为 ``TIMEOUT``，并触发所属 ``DriftRun`` 的计数器更新。

    Args:
        now: 判定超时所用的当前时间，为空时取系统当前时间

    Returns:
        标记为超时的节点数量
    """
    now = now or timezone.now()
    stale_statuses = (
        DriftRunNodeStatus.objects
        .filter(
            status=DriftRunNodeStatus.NodeStatus.PENDING,
            expected_at__lt=now,
        )
        .select_related("run")
    )

    if not stale_statuses.exists():
        return 0

    affected_runs = set()
    timeout_count = 0

    for node_status in stale_statuses:
        node_status.status = DriftRunNodeStatus.NodeStatus.TIMEOUT
        node_status.save(update_fields=["status"])
        affected_runs.add(node_status.run)
        timeout_count += 1
        Log.warning(
            f"[DriftScheduler] 节点 {node_status.node_id} 在运行 {node_status.run_id} 中超时"
        )

    # 更新所有受影响运行的计数器，判断运行是否可以结束
    for run in affected_runs:
        _update_run_counters(run)

    if timeout_count:
        Log.info(f"[DriftScheduler] 超时扫描完成: 标记 {timeout_count} 个节点为 TIMEOUT")

    return timeout_count
