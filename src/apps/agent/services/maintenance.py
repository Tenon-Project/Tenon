"""用量小时折与调度任务。

`AgentActivity` 是明细，趋势图直接扫它会全表扫描；`AgentUsageRollup` 是
按（小时, 供应商, 模型, 用途, 用户）预聚合的桶，`unique` 约束保证重跑
折叠**幂等**——调度器重启、手动补跑都不会把数字加两遍。

折叠口径：从明细按小时 `Trunc` 聚合后**覆盖**桶值，而不是累加。累加会
在重跑时翻倍；覆盖天然幂等，代价是同一小时内新增明细需要重折（调度
任务本来就会周期性重折最近若干小时）。

同时提供几个收敛任务：
- 回收超时运行（避免永远显示"生成中"）
- 过期审批置 expired
- 审计正文按保留期/预算清理
- 过期产物清理
"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timedelta, timezone as _timezone
from decimal import Decimal

from django.db import transaction
from django.db.models import Count, Sum
from django.db.models.functions import TruncHour

from src.apps.agent.models import (
    AgentActivity,
    AgentArtifact,
    AgentRun,
    AgentUsageRollup,
    RunStatus,
)
from src.apps.agent.repositories import artifacts as artifact_repo
from src.apps.agent.services import audit as audit_service
from src.util.logger import Log


#: 默认重折最近多少小时。留一点余量覆盖跨小时边界的迟到明细。
DEFAULT_ROLLUP_HOURS = 25

#: 判定"运行卡住"的默认阈值（分钟）。
STALE_RUN_MINUTES = 30

#: 扩展安装超时的宽限秒数：下载含 30s 连接 + 全量传输，慢网络也可能
#: 贴着 timeout_seconds 完成，超出该宽限才判定卡死。
STALE_EXTENSION_INSTALL_GRACE_SECONDS = 120

#: 单次折叠最多处理的桶数，避免一次任务把数据库锁太久。
MAX_BUCKETS_PER_RUN = 5000


@dataclass(frozen=True)
class RollupResult:
    """一次折叠的结果。

    Attributes
    ----------
    buckets:
        写入/更新的桶数。
    requests:
        参与折叠的请求总数。
    """

    buckets: int
    requests: int


def rollup_hourly(*, hours: int = DEFAULT_ROLLUP_HOURS, now=None) -> RollupResult:
    """把最近若干小时的明细折进小时桶。

    Parameters
    ----------
    hours:
        回溯小时数。
    now:
        折叠的截止时刻；默认当前时间。

    Returns
    -------
    RollupResult
        折叠统计。
    """
    moment = now or datetime.now(_timezone.utc)
    since = moment - timedelta(hours=max(1, min(int(hours), 24 * 30)))

    rows = (
        AgentActivity.objects.filter(created_at__gte=since, created_at__lte=moment)
        .annotate(bucket=TruncHour("created_at"))
        .values("bucket", "provider_key", "model_name", "purpose", "user_id")
        .annotate(
            requests=Count("id"),
            input_tokens=Sum("input_tokens"),
            output_tokens=Sum("output_tokens"),
            cached_tokens=Sum("cached_tokens"),
            cost=Sum("estimated_cost"),
        )
        .order_by("bucket")[:MAX_BUCKETS_PER_RUN]
    )

    buckets = 0
    total_requests = 0
    for row in rows:
        with transaction.atomic():
            AgentUsageRollup.objects.update_or_create(
                bucket_start=row["bucket"],
                provider_key=str(row["provider_key"] or ""),
                model_name=str(row["model_name"] or ""),
                purpose=str(row["purpose"] or ""),
                user_id=int(row["user_id"] or 0),
                defaults={
                    # 覆盖而不是累加：重跑幂等。
                    "requests": int(row["requests"] or 0),
                    "input_tokens": int(row["input_tokens"] or 0),
                    "output_tokens": int(row["output_tokens"] or 0),
                    "cached_tokens": int(row["cached_tokens"] or 0),
                    "cost": Decimal(str(row["cost"] or 0)),
                },
            )
        buckets += 1
        total_requests += int(row["requests"] or 0)

    Log.info(f"[Agent] 用量折叠：{buckets} 个桶、{total_requests} 次请求")
    return RollupResult(buckets=buckets, requests=total_requests)


def reclaim_stale_runs(*, minutes: int = STALE_RUN_MINUTES, now=None) -> int:
    """把卡住的运行收敛为失败。

    为什么必须有这个任务：流式运行由 consumer 的 asyncio 任务持有，进程
    重启或异常退出会让运行永远停在 running/waiting_approval，前端一直
    显示"生成中"且无法重新发消息。

    Parameters
    ----------
    minutes:
        超过多少分钟未完成视为卡住。
    now:
        判定时刻。

    Returns
    -------
    int
        收敛的运行数。
    """
    moment = now or datetime.now(_timezone.utc)
    cutoff = moment - timedelta(minutes=max(1, int(minutes)))
    stale = list(
        AgentRun.objects.filter(
            status__in=(RunStatus.QUEUED, RunStatus.RUNNING, RunStatus.WAITING_APPROVAL),
            created_at__lt=cutoff,
        ).order_by("id")[:500]
    )
    reclaimed = 0
    for run in stale:
        from src.apps.agent import repositories as repo

        if repo.cancel_run(run.pk, reason="运行超时未完成，已由回收任务收敛"):
            reclaimed += 1
    if reclaimed:
        Log.info(f"[Agent] 回收卡住运行：{reclaimed} 条")
    return reclaimed


def reclaim_stale_extension_installs(
    *,
    grace_seconds: int = STALE_EXTENSION_INSTALL_GRACE_SECONDS,
    now=None,
    limit: int = 100,
) -> int:
    """把卡死的个人扩展安装任务收敛为失败。

    为什么必须有这个任务：安装由独立 worker 消费，进程在下载/落库期
    崩溃会让 ``AgentJob`` 永远停在 ``queued``/``running``。幂等键唯一
    约束又让同一「用户+请求摘要+幂等键」的重重试返回卡死的旧行，该用户
    实际上再也装不上这个扩展（前端永远转圈，取消入口对卡死行无效）。

    口径：**只收敛、不自动重派**。安装落库非幂等（重复执行可能装出两
    份不同状态的扩展），误杀一个仍在慢速下载的任务后重派会放大风险；
    用户可「放弃并重新提交」换新幂等键重试。收敛 ``(timeout_seconds +
    宽限)`` 后才触发：下载每跳自带 30s 超时，正常任务在 ``timeout_seconds``
    内必终态，超出宽限即认定执行单元已死亡。

    并发安全：状态迁移走 ``advance_job`` 的行锁 + 合法迁移表——两个调度
    进程连扫只收敛一次；晚到的 queue item 因 ``failed→running`` 非法
    迁移被 handler 自动跳过，不会与收敛竞争落库。候选仅限
    ``extension_install`` 的非终态投影（任务量级小，无需粗筛窗口；
    粗筛窗口反而会漏掉 timeout_seconds 更小的任务）。

    Parameters
    ----------
    grace_seconds:
        超时宽限（秒），慢网络贴线完成的缓冲。
    now:
        判定时刻（测试注入）。
    limit:
        单轮上限，避免一次性长事务。

    Returns
    -------
    int
        收敛的任务数。
    """
    from src.apps.agent.models import AgentJob

    moment = now or datetime.now(_timezone.utc)
    grace = max(0, int(grace_seconds))
    task_limit = max(1, min(int(limit), 500))
    candidates = list(
        AgentJob.objects.filter(
            scope="extension_install",
            status__in=("queued", "running"),
        ).order_by("id")[:task_limit]
    )
    reclaimed = 0
    for job in candidates:
        deadline = job.updated_at + timedelta(
            seconds=max(0, int(job.timeout_seconds)) + grace
        )
        if moment <= deadline:
            continue
        from src.apps.agent import repositories as repo

        if repo.advance_job(
            job.pk,
            "failed",
            error_message="安装任务超时未完成，已由回收任务收敛；请放弃后重新提交安装",
        ):
            reclaimed += 1
    if reclaimed:
        Log.info(f"[Agent] 回收卡死的扩展安装任务：{reclaimed} 条")
    return reclaimed


def purge_audit_bodies(*, retention_days: int | None = None, max_bytes: int | None = None) -> dict[str, int]:
    """按保留期与存储预算清理审计正文。

    Parameters
    ----------
    retention_days:
        保留天数；None 用默认值（清理任务只按已有记录的到期时间判断）。
    max_bytes:
        压缩后总字节上限；None 用默认值。

    Returns
    -------
    dict[str, int]
        含 `records` / `blocks` / `freed_bytes`。
    """
    expired = audit_service.purge_expired()
    budget = audit_service.purge_by_budget(
        max_bytes=max_bytes if max_bytes is not None else audit_service.DEFAULT_MAX_BYTES,
    )
    return {
        "records": int(expired.get("records") or 0),
        "blocks": int(expired.get("blocks") or 0) + int(budget.get("blocks") or 0),
        "freed_bytes": int(budget.get("freed_bytes") or 0),
    }


def purge_artifacts(*, now=None, limit: int = 200) -> dict[str, int]:
    """清理过期产物：先改数据库状态，再删对象。

    Parameters
    ----------
    now:
        判定时刻。
    limit:
        单批上限。

    Returns
    -------
    dict[str, int]
        含 `expired`（置过期的行数）与 `objects_deleted`。
    """
    moment = now or datetime.now(_timezone.utc)
    candidates = list(
        AgentArtifact.objects.filter(
            # failed 行同样按 TTL 回收：它们占着 (session, virtual_path)
            # 唯一约束，不回收会让该路径永远建不回文件。
            status__in=(*artifact_repo.ACTIVE_STATUSES, "failed"),
            expires_at__lt=moment,
        ).order_by("id")[:max(1, int(limit))]
    )
    objects_deleted = 0
    expired = 0
    swept_sessions: set[tuple[int, int]] = set()
    for artifact in candidates:
        try:
            artifact_repo.transition_artifact(
                artifact.pk, expected_version=int(artifact.version or 1), status="expired",
            )
        except (artifact_repo.NotFound, artifact_repo.VersionConflict):
            # 并发下别人先处理了：跳过，不重复删对象。
            continue
        expired += 1
        # 对象删除在状态提交之后：状态是事实来源，对象删失败留孤儿比
        # "状态说还在、对象已删"更容易恢复。
        from src.apps.agent.services.artifacts import delete_object

        if delete_object(artifact.object_key):
            objects_deleted += 1
        if artifact.session_id is not None:
            swept_sessions.add((int(artifact.user_id), int(artifact.session_id)))
    # 会话工作区的目录占位对象不占数据库行：会话最后一个产物过期时，
    # 把整个会话前缀（残留占位/孤儿对象）一并扫掉。
    if swept_sessions:
        from src.apps.agent.services.workspace import purge_session_if_empty

        for user_id, session_id in sorted(swept_sessions):
            if purge_session_if_empty(user_id, session_id):
                objects_deleted += 1
    if expired:
        Log.info(f"[Agent] 清理过期产物：{expired} 条、对象 {objects_deleted} 个")
    return {"expired": expired, "objects_deleted": objects_deleted}


def purge_share_snapshots(*,now=None,limit:int=100)->dict[str,int]:
    """有界回收已撤销、到期和已删除来源的分享正文。"""
    from django.db.models import Exists,OuterRef,Q
    from src.apps.agent.models import AgentSessionShare,AgentSharedMessage,SessionState

    moment=now or datetime.now(_timezone.utc)
    batch=max(1,min(int(limit),200))
    with transaction.atomic():
        has_messages=AgentSharedMessage.objects.filter(share_id=OuterRef('pk'))
        candidates=AgentSessionShare.objects.filter(Q(revoked_at__isnull=False)|Q(expires_at__lte=moment)|Q(session__state=SessionState.DELETED)).annotate(has_messages=Exists(has_messages)).filter(has_messages=True)
        ids=list(candidates.order_by('created_at','pk').values_list('pk',flat=True)[:batch])
        messages,_=AgentSharedMessage.objects.filter(share_id__in=ids).delete()
        expired_ids=list(AgentSessionShare.objects.filter(expires_at__lte=moment).order_by('expires_at','pk').values_list('pk',flat=True)[:batch])
        shares=AgentSessionShare.objects.filter(pk__in=expired_ids).count()
        AgentSessionShare.objects.filter(pk__in=expired_ids).delete()
    return {'share_messages_deleted':messages,'shares_deleted':shares}


def purge_resources(*,now=None,limit:int=100)->dict[str,int]:
    """同一保留期任务回收分享快照与文件产物。"""
    shares=purge_share_snapshots(now=now,limit=limit)
    return {**purge_artifacts(now=now,limit=limit),**shares}


__all__ = [
    "DEFAULT_ROLLUP_HOURS",
    "MAX_BUCKETS_PER_RUN",
    "RollupResult",
    "STALE_EXTENSION_INSTALL_GRACE_SECONDS",
    "STALE_RUN_MINUTES",
    "purge_artifacts",
    "purge_resources",
    "purge_share_snapshots",
    "purge_audit_bodies",
    "reclaim_stale_extension_installs",
    "reclaim_stale_runs",
    "rollup_hourly",
]
