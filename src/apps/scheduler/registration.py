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
    """用于注册主系统内置任务的最小调度器接口协议。"""

    def add_interval_job(
        self,
        func: Callable[[], object],
        job_id: str,
        seconds: int,
        *,
        owner: str = "scheduler",
    ) -> None:
        """注册固定间隔执行的任务。

        Args:
            func: 每次触发时执行的无参可调用对象。
            job_id: 唯一调度任务标识。
            seconds: 执行间隔秒数。
            owner: 任务归属模块或子系统名。
        """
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
        """注册由 cron 表达式驱动的任务。

        Args:
            func: 匹配 cron 表达式时执行的无参可调用对象。
            job_id: 唯一调度任务标识。
            hour: cron 小时字段。
            minute: cron 分钟字段。
            day_of_week: cron 星期字段。
            owner: 任务归属模块或子系统名。
        """
        ...


def register_builtin_scheduler_jobs(
    runner: SchedulerJobRegistrar,
) -> None:
    """将全部主系统内置调度任务注册到指定运行器。

    独立 ``run_scheduler`` 进程与本地嵌入式 worker 共用本函数，确保不同运行模式下
    核心维护任务保持一致。

    Args:
        runner: 提供间隔与 cron 任务注册接口的调度器实现。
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
    # 恢复卡住的集群命令执行：补投排队孤儿，并将超时的金丝雀/运行态收敛为 failed；
    # 跨进程并发安全依赖处理器认领守卫和行锁非终态守卫。
    runner.add_interval_job(
        recover_stale_command_executions,
        "command_execution.recover_stale",
        60,
        owner="commandExecution",
    )
    # 节点自定时任务在 Node Agent 独立执行，批次到达终态后需在此收敛并发事件，
    # 以便触发 DAG 下游、失败通知和重叠执行判定。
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
    # TDengine 恢复探测与降级表回迁：按原时间戳幂等重放 6 族遥测；未配置时直接跳过。
    runner.add_interval_job(
        run_recovery_job,
        "tdengine.recovery_migrate",
        60,
        owner="tdengine",
    )
    # 未配置 TDengine 时按 KEEP_DAYS 清理降级表；已启用时跳过。
    runner.add_interval_job(
        run_retention_job,
        "tdengine.retention",
        24 * 3600,
        owner="tdengine",
    )
    # S3 恢复探测与本地对象回迁；纯本地模式下直接跳过。
    runner.add_interval_job(
        run_s3_recovery_job,
        "s3.recovery_migrate",
        60,
        owner="s3_storage",
    )
    # 降级登记自愈：补登漏登记本地对象并对账缺失文件。
    runner.add_interval_job(
        run_s3_reconcile_job,
        "s3.reconcile_registrations",
        15 * 60,
        owner="s3_storage",
    )
    # 降级登记保留清理：migrated 保留 7 天、failed 保留 30 天。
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
    # Agent 运行时维护：用量折叠、卡住运行/安装回收与产物清理。
    # 每轮通过 update_or_create 幂等重折最近 25 小时以覆盖迟到明细。
    runner.add_interval_job(
        agent_maintenance.rollup_hourly,
        "agent.rollup_usage_hourly",
        600,
        owner="agent",
    )
    # 回收因进程重启而滞留在 running 态的流式运行。
    runner.add_interval_job(
        agent_maintenance.reclaim_stale_runs,
        "agent.reclaim_stale_runs",
        120,
        owner="agent",
    )
    # 回收因 worker 崩溃滞留在 queued/running 态的个人扩展安装任务。
    # 仅标记为 failed（安装非幂等），由用户手动重新提交。
    runner.add_interval_job(
        agent_maintenance.reclaim_stale_extension_installs,
        "agent.reclaim_stale_extension_installs",
        120,
        owner="agent",
    )
    # 清扫进程被 SIGKILL 终止后遗留的 MCP 沙箱孤儿容器。
    runner.add_interval_job(
        sweep_orphan_mcp_containers,
        "agent.sweep_orphan_mcp_containers",
        300,
        owner="agent",
    )
    # 定期将聚合后的大屏数据推送至 screen SSE 频道。
    runner.add_interval_job(
        push_screen_data,
        "screen.push_data",
        20,
        owner="screen",
    )
    # 按保留期与存储预算双重上限清理审计正文。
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
