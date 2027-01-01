"""调度器监控模块：聚合内置与插件调度任务及其运行态。"""
from __future__ import annotations

from dataclasses import dataclass

from src.apps.scheduler.locks import JobLock, SchedulerLock


@dataclass(frozen=True)
class BuiltinJobDescriptor:
    """共享注册入口中内置调度任务的描述符。"""

    job_id: str
    owner: str
    kind: str  # 取值："interval" 或 "cron"。
    schedule: str  # 人类可读调度表达式。
    description: str


# 内置调度任务清单：需与 scheduler.registration 保持同步。
BUILTIN_SCHEDULER_JOBS: tuple[BuiltinJobDescriptor, ...] = (
    BuiltinJobDescriptor(
        job_id="package_proxy.maintenance_cleanup",
        owner="package_proxy",
        kind="interval",
        schedule="every 60s",
        description="清理包代理过期缓存和临时资源",
    ),
    BuiltinJobDescriptor(
        job_id="package_proxy.enqueue_recovery",
        owner="package_proxy",
        kind="interval",
        schedule="every 60s",
        description="恢复包代理未入队或中断的维护任务",
    ),
    BuiltinJobDescriptor(
        job_id="node_manager.alarm_trends",
        owner="node_manager",
        kind="interval",
        schedule="every 60s",
        description="节点告警趋势聚合（每分钟去重写入）",
    ),
    BuiltinJobDescriptor(
        job_id="node_manager.dispatch_gpu_health_collection",
        owner="node_manager",
        kind="interval",
        schedule="every 60s",
        description="按配置周期投递 GPU 健康采集 Worker",
    ),
    BuiltinJobDescriptor(
        job_id="node_manager.expire_gpu_alerts",
        owner="node_manager",
        kind="interval",
        schedule="every 300s",
        description="关闭长期未再评估的 GPU 告警事件",
    ),
    BuiltinJobDescriptor(
        job_id="plugin.install_snapshot.retention",
        owner="plugin",
        kind="interval",
        schedule="every 86400s",
        description="清理超出保留窗口的插件安装元数据快照",
    ),
    BuiltinJobDescriptor(
        job_id="plugin.gateway.sweep_expired",
        owner="plugin",
        kind="interval",
        schedule="every 30s",
        description="清理已过期的插件网关路由",
    ),
    BuiltinJobDescriptor(
        job_id="node_manager.sweep_stale_online_nodes",
        owner="node_manager",
        kind="interval",
        schedule="every 60s",
        description="清理长期未上报心跳但仍标记为在线的节点",
    ),
    BuiltinJobDescriptor(
        job_id="node_manager.expire_system_operations",
        owner="node_manager",
        kind="interval",
        schedule="every 30s",
        description="将超时的节点重启和关机操作标记为失败",
    ),
    BuiltinJobDescriptor(
        job_id="node_manager.expire_system_management_operations",
        owner="node_manager",
        kind="interval",
        schedule="every 30s",
        description="将超时的节点服务和防火墙管理操作标记为超时",
    ),
    BuiltinJobDescriptor(
        job_id="node_manager.expire_system_user_operations",
        owner="node_manager",
        kind="interval",
        schedule="every 30s",
        description="将超时的节点系统用户操作标记为超时",
    ),
    BuiltinJobDescriptor(
        job_id="node_manager.recover_pending_system_operations",
        owner="node_manager",
        kind="interval",
        schedule="every 30s",
        description="恢复服务重启前尚未下发的节点重启和关机操作",
    ),
    BuiltinJobDescriptor(
        job_id="node_manager.retry_system_operation_reservation_releases",
        owner="node_manager",
        kind="interval",
        schedule="every 30s",
        description="重试释放已终态节点系统操作保留的插件工作负载",
    ),
    BuiltinJobDescriptor(
        job_id="node_manager.expire_agent_upgrades",
        owner="node_manager",
        kind="interval",
        schedule="every 30s",
        description="将未回传终态的节点 Agent 升级标记为超时",
    ),
    BuiltinJobDescriptor(
        job_id="node_manager.expire_diagnostic_artifacts",
        owner="node_manager",
        kind="interval",
        schedule="every 300s",
        description="过期并清理受限节点诊断制品",
    ),
    BuiltinJobDescriptor(
        job_id="node_manager.expire_stalled_network_diagnostics",
        owner="node_manager",
        kind="interval",
        schedule="every 60s",
        description="将未回传终态的节点网络诊断标记为超时",
    ),
    BuiltinJobDescriptor(
        job_id="node_manager.expire_system_log_exports",
        owner="node_manager",
        kind="interval",
        schedule="every 300s",
        description="过期并清理受限系统日志导出",
    ),
    BuiltinJobDescriptor(
        job_id="node_manager.expire_system_log_follows",
        owner="node_manager",
        kind="interval",
        schedule="every 60s",
        description="停止超时的节点实时日志跟随会话",
    ),
    BuiltinJobDescriptor(
        job_id="node_manager.expire_maintenance_windows",
        owner="node_manager",
        kind="interval",
        schedule="every 60s",
        description="标记到期维护窗口并保持节点不可调度，等待人工处理",
    ),
    BuiltinJobDescriptor(
        job_id="node_manager.advance_maintenance_drains",
        owner="node_manager",
        kind="interval",
        schedule="every 30s",
        description="查询插件排空进度并在明确完成后进入维护模式",
    ),
    BuiltinJobDescriptor(
        job_id="node_manager.expire_maintenance_previews",
        owner="node_manager",
        kind="interval",
        schedule="every 60s",
        description="过期未执行的 Docker 和包缓存维护预览",
    ),
    BuiltinJobDescriptor(
        job_id="cluster_maintenance.reconcile_active_runs",
        owner="cluster_maintenance",
        kind="interval",
        schedule="every 30s",
        description="恢复滚动维护状态机并执行健康闸门",
    ),
    BuiltinJobDescriptor(
        job_id="command_execution.recover_stale",
        owner="commandExecution",
        kind="interval",
        schedule="every 60s",
        description="恢复卡死的集群命令：排队孤儿补投，金丝雀/运行超龄收敛为失败",
    ),
    BuiltinJobDescriptor(
        job_id="group_task.sweep_batches",
        owner="group_task",
        kind="interval",
        schedule="every 30s",
        description="聚合并收敛节点自定时任务的运行批次：终态批次 finalize 并发事件",
    ),
    BuiltinJobDescriptor(
        job_id="group_task.sweep_owner_validity",
        owner="group_task",
        kind="interval",
        schedule="every 300s",
        description="巡检定时任务负责人是否失效，暂停无人负责的计划下发并通知管理员",
    ),
    BuiltinJobDescriptor(
        job_id="auth.dispatch_user_session_revocations",
        owner="auth",
        kind="interval",
        schedule="every 30s",
        description="投递用户会话吊销事件到 worker 队列（幂等去重与重试由 worker 承接）",
    ),
    BuiltinJobDescriptor(
        job_id="guard.outbox_sweep",
        owner="guard",
        kind="interval",
        schedule="every 30s",
        description="补投 Guard 执行、终态收敛与撤销任务",
    ),
    BuiltinJobDescriptor(
        job_id="guard.invalidation_sweep",
        owner="guard",
        kind="interval",
        schedule="every 300s",
        description="检查在途审批的操作是否仍然有效",
    ),
    BuiltinJobDescriptor(
        job_id="guard.confirmation_expire",
        owner="guard",
        kind="interval",
        schedule="every 60s",
        description="过期未处理的确认挑战并收敛业务对象",
    ),
    BuiltinJobDescriptor(
        job_id="guard.escalation_sweep",
        owner="guard",
        kind="interval",
        schedule="every 300s",
        description="对超时未处理的审批阶段追加升级审批人",
    ),
    BuiltinJobDescriptor(
        job_id="guard.inbox_reconcile",
        owner="guard",
        kind="interval",
        schedule="every 600s",
        description="全量校对审批待办索引",
    ),
    BuiltinJobDescriptor(
        job_id="guard.daily_digest",
        owner="guard",
        kind="interval",
        schedule="every 86400s",
        description="生成预授权命中与自动放行每日摘要",
    ),
    BuiltinJobDescriptor(
        job_id="guard.backend_health",
        owner="guard",
        kind="interval",
        schedule="every 300s",
        description="巡检外部审批后端，连续失败后回落内置后端并收敛在途请求",
    ),
    BuiltinJobDescriptor(
        job_id="drift.run_due_profiles",
        owner="drift",
        kind="interval",
        schedule="every 60s",
        description="触发到期漂移检测",
    ),
    BuiltinJobDescriptor(
        job_id="drift.sweep_stale_runs",
        owner="drift",
        kind="interval",
        schedule="every 120s",
        description="清理过期漂移检测运行",
    ),
    BuiltinJobDescriptor(
        job_id="file_send.recover_v2_distribution_tasks",
        owner="file_send",
        kind="interval",
        schedule="every 60s",
        description="补投丢失的 V2 文件分发并收敛超时节点",
    ),
    BuiltinJobDescriptor(
        job_id="file_send.cleanup_temp_uploads",
        owner="file_send",
        kind="interval",
        schedule="every 900s",
        description="投递过期文件分发临时对象清理 Worker",
    ),
    BuiltinJobDescriptor(
        job_id="node_manager.cleanup_stale_import_uploads",
        owner="node_manager",
        kind="interval",
        schedule="every 900s",
        description="清理过期节点列表上传块与合并预览文件",
    ),
    BuiltinJobDescriptor(
        job_id="playbook.recover_stale_runs",
        owner="playbook",
        kind="interval",
        schedule="every 60s",
        description="补投中断的 Playbook Worker 运行",
    ),
    BuiltinJobDescriptor(
        job_id="dashboard.persist_api_call_counts",
        owner="dashboard",
        kind="interval",
        schedule="every 30s",
        description="将已关闭分钟的 API 调用计数异步持久化到 TDengine",
    ),
    BuiltinJobDescriptor(
        job_id="runtime.reconcile_expired_leases",
        owner="runtime",
        kind="interval",
        schedule="every 30s",
        description="将过期 Runtime Lease 交由 Worker 确认进程不存在后释放容量",
    ),
    BuiltinJobDescriptor(
        job_id="tdengine.recovery_migrate",
        owner="tdengine",
        kind="interval",
        schedule="every 60s",
        description="TDengine 恢复探测与降级表回迁：按原时间戳重放 6 族降级遥测",
    ),
    BuiltinJobDescriptor(
        job_id="tdengine.retention",
        owner="tdengine",
        kind="interval",
        schedule="every 24h",
        description="主库常驻模式下按保留天数清理 TDengine 降级表",
    ),
    BuiltinJobDescriptor(
        job_id="s3.recovery_migrate",
        owner="s3_storage",
        kind="interval",
        schedule="every 60s",
        description="S3 恢复探测与本地对象回迁：迁回降级期写入本地文件系统的对象",
    ),
    BuiltinJobDescriptor(
        job_id="s3.reconcile_registrations",
        owner="s3_storage",
        kind="interval",
        schedule="every 15min",
        description="S3 降级登记对账：补登本地已写入但未登记的对象，清理登记行缺失的对象",
    ),
    BuiltinJobDescriptor(
        job_id="s3.retention_cleanup",
        owner="s3_storage",
        kind="interval",
        schedule="every 24h",
        description="S3 降级登记保留清理：migrated 保留 7 天、failed 保留 30 天",
    ),
    # 管理页展示的 Agent 运行时任务，便于运维监控用量折叠与清理状态。
    BuiltinJobDescriptor(
        job_id="agent.trigger_tick", owner="agent", kind="interval", schedule="every 15s",
        description="检查到期的 Agent 周期任务并派发到后台执行",
    ),
    BuiltinJobDescriptor(
        job_id="os_package_proxy.maintenance", owner="os_package_proxy", kind="interval", schedule="every 300s",
        description="清理系统软件包代理过期的上传、下载和缓存记录",
    ),
    BuiltinJobDescriptor(
        job_id="agent.rollup_usage_hourly",
        owner="agent",
        kind="interval",
        schedule="every 600s",
        description="将最近 25 小时的 LLM 用量明细折叠为小时桶（覆盖式写入，重跑幂等）",
    ),
    BuiltinJobDescriptor(
        job_id="agent.reclaim_stale_runs",
        owner="agent",
        kind="interval",
        schedule="every 120s",
        description="把超时未完成的 Agent 运行收敛为失败，避免前端永久显示生成中",
    ),
    BuiltinJobDescriptor(
        job_id="agent.purge_audit_bodies",
        owner="agent",
        kind="interval",
        schedule="every 3600s",
        description="按保留期与存储预算清理 Agent 审计正文块并释放引用",
    ),
    BuiltinJobDescriptor(
        job_id="agent.purge_artifacts",
        owner="agent",
        kind="interval",
        schedule="every 900s",
        description="回收过期会话产物、已撤销和过期的分享快照",
    ),
    BuiltinJobDescriptor(
        job_id="agent.reclaim_stale_extension_installs",
        owner="agent",
        kind="interval",
        schedule="every 120s",
        description="把超时未完成的个人扩展安装任务收敛为失败（worker 崩溃后的孤儿任务）",
    ),
    BuiltinJobDescriptor(
        job_id="agent.sweep_orphan_mcp_containers",
        owner="agent",
        kind="interval",
        schedule="every 300s",
        description="强制终止超龄的 sm-mcp-* 孤儿沙箱容器（执行进程 kill -9 后 daemon 保留）",
    ),
    BuiltinJobDescriptor(
        job_id="screen.push_data",
        owner="screen",
        kind="interval",
        schedule="every 20s",
        description="聚合大屏数据并推送到 screen SSE 频道",
    ),
    BuiltinJobDescriptor(
        job_id="permission.cleanup_expired",
        owner="permission_manager",
        kind="interval",
        schedule="every 300s",
        description="定时清理过期 LP 临时权限节点、临时继承边与临时成员关系",
    ),
    BuiltinJobDescriptor(
        job_id="node_manager.dispatch_storage_inventory_collection",
        owner="node_manager",
        kind="interval",
        schedule="every 60s",
        description="按周期向在线节点投递磁盘清单采集请求",
    ),
    BuiltinJobDescriptor(
        job_id="node_manager.expire_storage_operations",
        owner="node_manager",
        kind="interval",
        schedule="every 30s",
        description="将超时未回执的磁盘管理操作标记为超时",
    ),
    BuiltinJobDescriptor(
        job_id="node_manager.expire_storage_health_samples",
        owner="node_manager",
        kind="interval",
        schedule="every 3600s",
        description="按保留期裁剪磁盘健康采样",
    ),
    BuiltinJobDescriptor(
        job_id="node_manager.expire_storage_data_root_changes",
        owner="node_manager",
        kind="interval",
        schedule="every 60s",
        description="收敛长期未确认的节点数据根目录变更",
    ),
    BuiltinJobDescriptor(
        job_id="node_manager.dispatch_docker_builder_prune",
        owner="node_manager",
        kind="interval",
        schedule="every 1800s",
        description="磁盘占用超过阈值时投递训练临时镜像与 buildx 缓存清理",
    ),
)


def _job_running(job_id: str) -> bool:
    """返回指定任务当前是否持有执行锁。

    Args:
        job_id: 调度任务标识。

    Returns:
        bool: 任务锁当前被持有时返回 ``True``，否则返回 ``False``。
    """
    return JobLock(job_id).is_locked()


def _runner_lock_held() -> bool:
    """返回当前是否存在持有单实例锁的调度器运行器。

    Returns:
        bool: ``scheduler_runner`` 锁存在活动持有者时返回 ``True``。
    """
    return bool(SchedulerLock("scheduler_runner").current_owner())


def _builtin_jobs_snapshot() -> list[dict]:
    """构建全部已声明内置调度任务的运行态快照列表。

    Returns:
        list[dict]: 附带实时 ``running`` 状态的任务字典列表。
    """
    return [
        {
            "job_id": job.job_id,
            "owner": job.owner,
            "source": "builtin",
            "kind": job.kind,
            "schedule": job.schedule,
            "description": job.description,
            "running": _job_running(job.job_id),
        }
        for job in BUILTIN_SCHEDULER_JOBS
    ]


def _plugin_jobs_snapshot() -> list[dict]:
    """构建已启用插件所声明调度任务的运行态快照列表。

    从 ``Plugin.manifest`` 中读取规范化后的 ``scheduler_jobs`` 条目。

    Returns:
        list[dict]: 序列化后的插件任务字典列表；插件表不可用时返回空列表。
    """
    snapshot: list[dict] = []
    try:
        from src.apps.plugin.models import Plugin

        for plugin in Plugin.objects.filter(status="enabled").iterator():
            manifest = plugin.manifest or {}
            scheduler_jobs = manifest.get("scheduler_jobs") or []
            if not isinstance(scheduler_jobs, list):
                continue
            plugin_id = plugin.name
            for job in scheduler_jobs:
                if not isinstance(job, dict):
                    continue
                job_id = job.get("id") or ""
                schedule = job.get("schedule") or {}
                if schedule.get("interval_seconds") is not None:
                    kind = "interval"
                    schedule_desc = f"every {int(schedule['interval_seconds'])}s"
                else:
                    cron = schedule.get("cron") or {}
                    kind = "cron"
                    schedule_desc = (
                        f"{cron.get('minute', '0')} {cron.get('hour', '*')} "
                        f"{cron.get('day_of_week', '*')}"
                    )
                namespaced_id = f"plugin:{plugin_id}:{job_id}"
                snapshot.append({
                    "job_id": namespaced_id,
                    "owner": plugin_id,
                    "source": "plugin",
                    "kind": kind,
                    "schedule": schedule_desc,
                    "description": job.get("task_type", ""),
                    "task_type": job.get("task_type", ""),
                    "payload": job.get("payload", {}),
                    "single_instance": bool(job.get("single_instance", True)),
                    "running": _job_running(namespaced_id),
                })
    except Exception:
        # 测试或未初始化环境下插件表可能不可用。
        pass
    return snapshot


def get_scheduler_overview() -> dict:
    """返回供管理 API 展示的聚合调度器总览载荷。

    Returns:
        dict: 包含 ``runner_active``、任务总数、来源计数和 ``jobs`` 列表的总览字典。
    """
    builtin = _runtime_jobs_snapshot("scheduler_runner", "builtin", _builtin_jobs_snapshot())
    plugin = _runtime_jobs_snapshot("plugin_scheduler_port", "plugin", _plugin_jobs_snapshot())
    all_jobs = builtin + plugin
    running_count = sum(1 for job in all_jobs if job["running"])
    return {
        "runner_active": _runner_lock_held(),
        "total": len(all_jobs),
        "running": running_count,
        "builtin_count": len(builtin),
        "plugin_count": len(plugin),
        "jobs": all_jobs,
    }


def _runtime_jobs_snapshot(lock_name: str, source: str, declared: list[dict]) -> list[dict]:
    """将 ``lock_name`` 发布的实时任务触发信息与已声明清单合并。

    若 Redis 中暂无活跃快照，则回退返回 ``declared``。

    Args:
        lock_name: 发布活动快照的 Redis 调度器锁名称。
        source: 任务来源标识（``"builtin"`` 或 ``"plugin"``）。
        declared: 用于补全元数据与回退的已声明任务字典列表。

    Returns:
        list[dict]: 排序并补全元数据后的实时任务列表。
    """
    jobs = SchedulerLock(lock_name).current_jobs()
    if jobs is None:
        return declared
    by_id = {job["job_id"]: job for job in declared}
    snapshot = []
    for job_id, schedule in sorted(jobs.items()):
        details = by_id.get(job_id)
        if details is None:
            owner = job_id.split(":", 2)[1] if source == "plugin" and job_id.count(":") >= 2 else job_id.split(".", 1)[0]
            details = {
                "job_id": job_id, "owner": owner, "source": source,
                "kind": "cron" if schedule.startswith("cron[") else "interval",
                "schedule": schedule, "description": "", "running": _job_running(job_id),
            }
        snapshot.append(details)
    return snapshot
