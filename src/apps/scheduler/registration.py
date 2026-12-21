"""主系统内置调度任务的唯一注册入口。"""
from __future__ import annotations

from collections.abc import Callable
from typing import Protocol

from src.apps.core.guard.services.backend_health import sweep_backend_health
from src.apps.core.guard.tasks import (
    enqueue_inbox_reconcile,
    enqueue_outbox_dispatch,
    run_confirmation_expiry_sweep,
    run_daily_digest,
    run_escalation_sweep,
    run_invalidation_sweep,
)
from src.apps.core.runtime_control.reconcile import enqueue_runtime_reconcile
from src.apps.agent.services import maintenance as agent_maintenance
from src.apps.agent.services.mcp_sandbox import sweep_orphan_mcp_containers
from src.apps.screen.sse import push_screen_data
from src.apps.auth.services.session_revocation_events import enqueue_pending_user_session_revocations
from src.apps.cluster_maintenance.tasks import reconcile_active_runs
from src.apps.group.commandExecution.services.recovery import recover_stale_command_executions
from src.apps.group.drift.scheduler import run_due_drift_profiles, sweep_stale_drift_runs
from src.apps.group.file_send.recovery import recover_file_distribution_tasks
from src.apps.group.file_send.upload_cleanup import enqueue_temp_upload_cleanup
from src.apps.group.group_task.services.batch_finalize import sweep_group_task_batches
from src.apps.group.group_task.services.schedule_guard import sweep_task_owner_validity
from src.apps.group.playbook.tasks import recover_stale_playbook_runs
from src.apps.node_manager.tasks import (
    enqueue_docker_builder_prune,
    enqueue_gpu_alert_expiry,
    enqueue_gpu_health_collection,
    enqueue_storage_inventory_collection,
)
from src.apps.node_manager.tasks import tasks as NodeManagerTasks
from src.apps.permission_manager.services.cleanup_service import cleanup_expired_permissions
from src.apps.tdengine.recovery import run_recovery_job, run_retention_job
from src.apps.s3_storage.recovery import run_recovery_job as run_s3_recovery_job
from src.apps.s3_storage.recovery import run_reconcile_job as run_s3_reconcile_job
from src.apps.s3_storage.recovery import run_retention_job as run_s3_retention_job
from src.middleware.APICallCounterMiddleware import flush_pending_api_call_counts


class SchedulerJobRegistrar(Protocol):
    """供主系统内置任务注册使用的最小调度器接口。"""

    def add_interval_job(
        self,
        func: Callable[[], object],
        job_id: str,
        seconds: int,
        *,
        owner: str = "scheduler",
    ) -> None:
        """注册固定间隔执行的任务。"""
        ...

    def add_cron_job(
        self,
        func: Callable[[], object],
        job_id: str,
        *,
        hour: int | str = "*",
        minute: int | str = "0",
        day_of_week: int | str = "*",
        owner: str = "scheduler",
    ) -> None:
        """注册 cron 表达式驱动的任务。"""
        ...


def register_builtin_scheduler_jobs(
    runner: SchedulerJobRegistrar,
) -> None:
    """将全部主系统内置任务注册到指定调度器。

    独立 ``run_scheduler`` 进程和本地 embedded worker 必须共同调用本函数，
    以保证节点在线清扫、审批过期等主系统任务不会因运行模式不同而缺失。
    """
    from functools import partial
    from src.apps.core.modules.loader import load_module_manifests
    from src.apps.workers.task_queue import TaskQueue

    for module in load_module_manifests():
        for spec in module.scheduler_jobs:
            if spec.worker_queue and spec.interval_seconds > 0:
                runner.add_interval_job(
                    partial(TaskQueue.enqueue, spec.worker_queue, spec.job_id, {}),
                    spec.job_id, spec.interval_seconds, owner=module.module_id,
                )
    node_tasks = NodeManagerTasks()
    runner.add_interval_job(
        node_tasks.handle_alarm_trends,
        "node_manager.alarm_trends",
        60,
        owner="node_manager",
    )
    runner.add_interval_job(
        enqueue_gpu_health_collection,
        "node_manager.dispatch_gpu_health_collection",
        60,
        owner="node_manager",
    )
    runner.add_interval_job(
        enqueue_gpu_alert_expiry,
        "node_manager.expire_gpu_alerts",
        300,
        owner="node_manager",
    )
    runner.add_interval_job(
        node_tasks.sweep_stale_online_nodes,
        "node_manager.sweep_stale_online_nodes",
        60,
        owner="node_manager",
    )
    runner.add_interval_job(
        node_tasks.expire_system_operations,
        "node_manager.expire_system_operations",
        30,
        owner="node_manager",
    )
    runner.add_interval_job(
        node_tasks.expire_system_management_operations,
        "node_manager.expire_system_management_operations",
        30,
        owner="node_manager",
    )
    runner.add_interval_job(
        enqueue_storage_inventory_collection,
        "node_manager.dispatch_storage_inventory_collection",
        60,
        owner="node_manager",
    )
    runner.add_interval_job(
        node_tasks.expire_storage_operations,
        "node_manager.expire_storage_operations",
        30,
        owner="node_manager",
    )
    runner.add_interval_job(
        node_tasks.expire_system_user_operations,
        "node_manager.expire_system_user_operations",
        30,
        owner="node_manager",
    )
    runner.add_interval_job(
        node_tasks.expire_storage_health_samples,
        "node_manager.expire_storage_health_samples",
        3600,
        owner="node_manager",
    )
    runner.add_interval_job(
        node_tasks.expire_storage_data_root_changes,
        "node_manager.expire_storage_data_root_changes",
        60,
        owner="node_manager",
    )
    runner.add_interval_job(
        enqueue_docker_builder_prune,
        "node_manager.dispatch_docker_builder_prune",
        1800,
        owner="node_manager",
    )
    runner.add_interval_job(
        node_tasks.recover_pending_system_operations,
        "node_manager.recover_pending_system_operations",
        30,
        owner="node_manager",
    )
    runner.add_interval_job(
        node_tasks.retry_system_operation_reservation_releases,
        "node_manager.retry_system_operation_reservation_releases",
        30,
        owner="node_manager",
    )
    runner.add_interval_job(
        node_tasks.expire_agent_upgrades,
        "node_manager.expire_agent_upgrades",
        30,
        owner="node_manager",
    )
    runner.add_interval_job(
        node_tasks.expire_diagnostic_artifacts,
        "node_manager.expire_diagnostic_artifacts",
        300,
        owner="node_manager",
    )
    runner.add_interval_job(
        node_tasks.expire_stalled_network_diagnostics,
        "node_manager.expire_stalled_network_diagnostics",
        60,
        owner="node_manager",
    )
    runner.add_interval_job(
        node_tasks.expire_system_log_exports,
        "node_manager.expire_system_log_exports",
        300,
        owner="node_manager",
    )
    runner.add_interval_job(
        node_tasks.expire_system_log_follows,
        "node_manager.expire_system_log_follows",
        60,
        owner="node_manager",
    )
    runner.add_interval_job(
        node_tasks.expire_maintenance_windows,
        "node_manager.expire_maintenance_windows",
        60,
        owner="node_manager",
    )
    runner.add_interval_job(
        node_tasks.advance_maintenance_drains,
        "node_manager.advance_maintenance_drains",
        30,
        owner="node_manager",
    )
    runner.add_interval_job(
        node_tasks.expire_maintenance_previews,
        "node_manager.expire_maintenance_previews",
        60,
        owner="node_manager",
    )
    runner.add_interval_job(
        node_tasks.cleanup_stale_import_uploads,
        "node_manager.cleanup_stale_import_uploads",
        15 * 60,
        owner="node_manager",
    )
    runner.add_interval_job(
        reconcile_active_runs,
        "cluster_maintenance.reconcile_active_runs",
        30,
        owner="cluster_maintenance",
    )
    # 集群命令执行半死态恢复：排队孤儿补投、金丝雀/运行卡死收敛为 failed。
    # worker 崩溃后记录会停在非终态永久"执行中"；恢复进程只写 DB 并发
    # 事件（与 worker 进程无共享幂等字段），跨进程并发安全靠 handler 的
    # claim 守卫 + 行锁非终态守卫。
    runner.add_interval_job(
        recover_stale_command_executions,
        "command_execution.recover_stale",
        60,
        owner="commandExecution",
    )
    # 节点自定时任务在 Node Agent 独立进程执行，完成信号只能靠批次聚合
    # 补全：全部节点审计到终态后 finalize 并发事件，否则 DAG 下游、
    # 失败通知与 has_active_batch 重叠判定对 cron 任务恒失效。
    runner.add_interval_job(
        sweep_group_task_batches,
        "group_task.sweep_batches",
        30,
        owner="group_task",
    )
    runner.add_interval_job(
        sweep_task_owner_validity,
        "group_task.sweep_owner_validity",
        300,
        owner="group_task",
    )
    runner.add_interval_job(
        enqueue_outbox_dispatch,
        "guard.outbox_sweep",
        30,
        owner="guard",
    )
    runner.add_interval_job(
        run_invalidation_sweep,
        "guard.invalidation_sweep",
        300,
        owner="guard",
    )
    runner.add_interval_job(
        run_confirmation_expiry_sweep,
        "guard.confirmation_expire",
        60,
        owner="guard",
    )
    runner.add_interval_job(
        run_escalation_sweep,
        "guard.escalation_sweep",
        300,
        owner="guard",
    )
    runner.add_interval_job(
        enqueue_inbox_reconcile,
        "guard.inbox_reconcile",
        600,
        owner="guard",
    )
    from src.apps.core.guard.config import get_daily_digest_time

    digest_hour, digest_minute = (
        int(part) for part in get_daily_digest_time().split(":", 1)
    )
    runner.add_cron_job(
        run_daily_digest,
        "guard.daily_digest",
        hour=digest_hour,
        minute=digest_minute,
        owner="guard",
    )
    runner.add_interval_job(
        sweep_backend_health,
        "guard.backend_health",
        300,
        owner="guard",
    )
    runner.add_interval_job(
        enqueue_pending_user_session_revocations,
        "auth.dispatch_user_session_revocations",
        30,
        owner="auth",
    )
    runner.add_interval_job(
        run_due_drift_profiles,
        "drift.run_due_profiles",
        60,
        owner="drift",
    )
    runner.add_interval_job(
        sweep_stale_drift_runs,
        "drift.sweep_stale_runs",
        120,
        owner="drift",
    )
    runner.add_interval_job(
        recover_file_distribution_tasks,
        "file_send.recover_v2_distribution_tasks",
        60,
        owner="file_send",
    )
    runner.add_interval_job(
        enqueue_temp_upload_cleanup,
        "file_send.cleanup_temp_uploads",
        15 * 60,
        owner="file_send",
    )
    runner.add_interval_job(
        recover_stale_playbook_runs,
        "playbook.recover_stale_runs",
        60,
        owner="playbook",
    )
    runner.add_interval_job(
        flush_pending_api_call_counts,
        "dashboard.persist_api_call_counts",
        30,
        owner="dashboard",
    )
    # TDengine 恢复探测与降级表回迁：降级期写入主库的 6 族遥测在 TDengine
    # 恢复后按原时间戳重放（幂等），成功行即删。未配置 TDengine 时直接返回。
    runner.add_interval_job(
        run_recovery_job,
        "tdengine.recovery_migrate",
        60,
        owner="tdengine",
    )
    # 未配置 TDengine（主库常驻）时按 KEEP_DAYS 清理降级表，对齐 TDengine
    # 的 KEEP 语义；配置了 TDengine 时跳过（回迁成功即删）。
    runner.add_interval_job(
        run_retention_job,
        "tdengine.retention",
        24 * 3600,
        owner="tdengine",
    )
    # S3 存储恢复探测与本地对象回迁：降级期写入本地文件系统的对象在 S3
    # 恢复后迁回并删除本地文件；未配置 S3（纯本地模式）直接返回。
    runner.add_interval_job(
        run_s3_recovery_job,
        "s3.recovery_migrate",
        60,
        owner="s3_storage",
    )
    # 降级登记自愈：扫描本地文件系统补登登记失败的对象、清理本地已缺失的
    # 登记行。低频即可（仅收敛 DB 与文件系统的不一致）。
    runner.add_interval_job(
        run_s3_reconcile_job,
        "s3.reconcile_registrations",
        15 * 60,
        owner="s3_storage",
    )
    # 登记行保留清理：migrated 7 天、failed 30 天，避免随对象键无界增长。
    runner.add_interval_job(
        run_s3_retention_job,
        "s3.retention_cleanup",
        24 * 60 * 60,
        owner="s3_storage",
    )
    runner.add_interval_job(
        enqueue_runtime_reconcile,
        "runtime.reconcile_expired_leases",
        30,
        owner="runtime",
    )
    # Agent 运行时：折叠用量、收敛卡住的运行与过期审批、清理审计正文与过期产物。
    #
    # 折叠每小时重折最近 25 小时（覆盖跨小时边界到达的迟到明细），
    # 用 `update_or_create` 覆盖而非累加，重跑幂等。
    runner.add_interval_job(
        agent_maintenance.rollup_hourly,
        "agent.rollup_usage_hourly",
        600,
        owner="agent",
    )
    # 卡住的运行必须收敛：流式任务由 consumer 的 asyncio 任务持有，进程
    # 重启后运行会永远停在 running，前端一直显示"生成中"。
    runner.add_interval_job(
        agent_maintenance.reclaim_stale_runs,
        "agent.reclaim_stale_runs",
        120,
        owner="agent",
    )
    # 卡死的个人扩展安装任务同样收敛：worker 在下载期崩溃会让 AgentJob
    # 永远停在 queued/running，且幂等键唯一使同一用户再也装不上该扩展。
    # 只收敛为 failed（安装非幂等，不自动重派），用户可重新提交。
    runner.add_interval_job(
        agent_maintenance.reclaim_stale_extension_installs,
        "agent.reclaim_stale_extension_installs",
        120,
        owner="agent",
    )
    # MCP 沙箱孤儿容器清扫：执行进程被 kill -9 时 finally 的 docker kill
    # 不会执行，容器由 daemon 保留成孤儿；周期按前缀强扫。
    runner.add_interval_job(
        sweep_orphan_mcp_containers,
        "agent.sweep_orphan_mcp_containers",
        300,
        owner="agent",
    )
    # 大屏 SSE 数据发布：聚合 view_data 推送到 screen 频道；订阅端连接后
    # 靠这条周期推送获得实时更新。
    runner.add_interval_job(
        push_screen_data,
        "screen.push_data",
        20,
        owner="screen",
    )
    # 审计正文清理按保留期与存储预算双口径：保留期合规，预算防止磁盘打满。
    runner.add_interval_job(
        agent_maintenance.purge_audit_bodies,
        "agent.purge_audit_bodies",
        3600,
        owner="agent",
    )
    runner.add_interval_job(
        agent_maintenance.purge_resources,
        "agent.purge_artifacts",
        900,
        owner="agent",
    )
    runner.add_interval_job(
        cleanup_expired_permissions,
        "permission.cleanup_expired",
        300,
        owner="permission_manager",
    )
