"""独立调度器 Runner 的单元测试：任务注册、单实例锁与调度总览聚合。"""
from __future__ import annotations

from collections.abc import Callable
from io import StringIO
from unittest.mock import MagicMock, patch

from django.core.cache import cache
from django.core.management import call_command
from django.test import override_settings

from src.apps.scheduler.runner import SchedulerRunner


def test_scheduler_job_releases_connections_even_after_failure():
    runner = SchedulerRunner()
    with patch("src.apps.scheduler.runner.JobLock") as lock, patch("src.apps.scheduler.runner.close_old_connections") as close:
        lock.return_value.guard.return_value.__enter__.return_value = True
        runner._wrap_job("failed", MagicMock(side_effect=RuntimeError("failed")))()
        assert close.call_count == 2


def test_single_instance_ticks_coalesce_only_for_empty_high_frequency_jobs():
    from src.apps.plugin.core.port_adapters import SchedulerPortAdapter
    from src.apps.plugin.ports.scheduler import IntervalSchedule, SchedulerJobSpec

    queue = MagicMock()
    adapter = SchedulerPortAdapter(runner=MagicMock(), task_queue_cls=queue)
    for interval, payload, single, expected in [(1, {}, True, True), (1, {}, False, False),
                                                (2, {}, True, False), (1, {"id": 4}, True, False)]:
        adapter._tick(SchedulerJobSpec("example", "refresh", IntervalSchedule(interval),
                                       "example.refresh", payload, single_instance=single))
        assert ("coalesce_key" in queue.enqueue.call_args.kwargs) == expected


def test_runner_keeps_jobs_registered_before_start():
    """start 前注册的任务应在启动时全部提交给底层调度器。"""
    runner = SchedulerRunner()
    runner._lock = MagicMock()
    runner._lock.acquire.return_value = True

    runner.add_interval_job(lambda: None, "unit.interval", 10, owner="unit")
    runner.add_cron_job(
        lambda: None,
        "unit.cron",
        hour=2,
        minute=3,
        day_of_week="mon",
        owner="unit",
    )

    with patch("src.apps.scheduler.runner.BackgroundScheduler") as scheduler_cls, \
            patch("src.apps.scheduler.runner.signal.signal"):
        scheduler = MagicMock()
        scheduler_cls.return_value = scheduler

        assert runner.start() is True

    assert scheduler.add_job.call_count == 2
    assert {call.kwargs["id"] for call in scheduler.add_job.call_args_list} == {
        "unit.interval",
        "unit.cron",
    }


def test_runner_background_start_does_not_replace_process_signal_handlers():
    """embedded 调度器应在后台运行，且不得劫持 ASGI 进程的信号处理。"""
    runner = SchedulerRunner()
    runner._lock = MagicMock()
    runner._lock.acquire.return_value = True
    runner.add_interval_job(lambda: None, "unit.background", 10, owner="unit")

    with patch("src.apps.scheduler.runner.BackgroundScheduler") as scheduler_cls, \
            patch("src.apps.scheduler.runner.signal.signal") as signal_handler, \
            patch("src.apps.scheduler.runner.threading.Thread") as thread_cls:
        scheduler = MagicMock()
        scheduler_cls.return_value = scheduler
        refresh_thread = MagicMock()
        thread_cls.return_value = refresh_thread

        assert runner.start_background() is True

    scheduler.start.assert_called_once_with()
    refresh_thread.start.assert_called_once_with()
    signal_handler.assert_not_called()
    runner.stop()


def test_runner_stop_is_idempotent():
    """信号处理与 finally 重复停止时只能关闭一次调度器。"""
    runner = SchedulerRunner()
    scheduler = MagicMock()
    runner._scheduler = scheduler

    runner.stop()
    runner.stop()

    scheduler.shutdown.assert_called_once_with(wait=False)
    assert runner._scheduler is None


def test_scheduler_lock_uses_unserialized_redis_owner_for_refresh_and_release():
    """调度器锁必须用原生 Redis 值，避免 Django 缓存序列化破坏 owner 比较。"""
    from src.apps.scheduler.locks import SchedulerLock

    client = MagicMock()
    client.set.return_value = True
    client.eval.return_value = 1
    lock = SchedulerLock("unit-raw-owner", ttl=45)

    with patch.object(SchedulerLock, "_redis_client", return_value=client):
        assert lock.acquire() is True
        assert lock.refresh() is True
        assert lock.release() is True

    client.set.assert_called_once_with(lock._key, lock._owner, nx=True, ex=45)
    assert client.eval.call_count == 2


def test_job_lock_uses_unserialized_redis_owner_when_available():
    """任务锁在 Redis 环境也应原子获取并可由原 owner 释放。"""
    from src.apps.scheduler.locks import JobLock, SchedulerLock

    client = MagicMock()
    client.set.return_value = True
    client.eval.return_value = 1
    lock = JobLock("unit-job-owner", ttl=45)

    with patch.object(SchedulerLock, "_redis_client", return_value=client):
        assert lock.acquire() is True
        assert lock.is_locked() is True
        assert lock.release() is True

    client.set.assert_called_once_with(lock._key, lock._owner, nx=True, ex=45)
    client.exists.assert_called_once_with(lock._key)
    client.eval.assert_called_once()


def test_builtin_scheduler_registration_is_shared_by_all_runtime_modes():
    """共享注册入口应包含主系统全部内置任务与正确归属。"""
    from src.apps.scheduler.registration import register_builtin_scheduler_jobs

    interval_jobs: list[dict[str, object]] = []
    cron_jobs: list[dict[str, object]] = []

    class FakeRegistrar:
        """记录调度任务，不启动真实调度线程。"""

        def add_interval_job(
            self,
            func: Callable[[], object],
            job_id: str,
            seconds: int,
            *,
            owner: str = "scheduler",
        ) -> None:
            """记录 interval 任务。"""
            interval_jobs.append({
                "func": func,
                "job_id": job_id,
                "seconds": seconds,
                "owner": owner,
            })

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
            """记录 cron 任务。"""
            cron_jobs.append({
                "func": func,
                "job_id": job_id,
                "hour": hour,
                "minute": minute,
                "day_of_week": day_of_week,
                "owner": owner,
            })

    register_builtin_scheduler_jobs(FakeRegistrar())

    assert {str(job["job_id"]) for job in interval_jobs} == {
        "package_proxy.maintenance_cleanup",
        "package_proxy.enqueue_recovery",
        "node_manager.alarm_trends",
        "plugin.install_snapshot.retention",
        "plugin.gateway.sweep_expired",
        "node_manager.sweep_stale_online_nodes",
        "node_manager.dispatch_gpu_health_collection",
        "node_manager.expire_gpu_alerts",
        "node_manager.expire_system_operations",
        "node_manager.recover_pending_system_operations",
        "node_manager.retry_system_operation_reservation_releases",
        "node_manager.expire_system_management_operations",
        "node_manager.expire_system_user_operations",
        "node_manager.expire_agent_upgrades",
        "node_manager.expire_diagnostic_artifacts",
        "node_manager.expire_stalled_network_diagnostics",
        "node_manager.expire_system_log_exports",
        "node_manager.expire_system_log_follows",
        "node_manager.expire_maintenance_windows",
        "node_manager.advance_maintenance_drains",
        "node_manager.expire_maintenance_previews",
        "node_manager.cleanup_stale_import_uploads",
        "cluster_maintenance.reconcile_active_runs",
        # 集群命令半死态恢复 + 节点自定时任务批次聚合。
        "command_execution.recover_stale",
        "group_task.sweep_batches",
        "group_task.sweep_owner_validity",
        "guard.outbox_sweep",
        "guard.invalidation_sweep",
        "guard.confirmation_expire",
        "guard.escalation_sweep",
        "guard.inbox_reconcile",
        "guard.backend_health",
        "auth.dispatch_user_session_revocations",
        "drift.run_due_profiles",
        "drift.sweep_stale_runs",
        "file_send.recover_v2_distribution_tasks",
        "file_send.cleanup_temp_uploads",
        "playbook.recover_stale_runs",
        "dashboard.persist_api_call_counts",
        "runtime.reconcile_expired_leases",
        # 外部依赖降级恢复：TDengine 回迁/保留、S3 回迁/登记对账。
        "tdengine.recovery_migrate",
        "tdengine.retention",
        "s3.recovery_migrate",
        "s3.reconcile_registrations",
        "s3.retention_cleanup",
        # Agent 运行时：用量折叠、卡住运行收敛、审计正文与产物清理。
        # 过期审批收敛已移出内置调度（见「移除过期审批任务」提交），不再注册间隔任务。
        "agent.rollup_usage_hourly",
        "os_package_proxy.maintenance",
        "agent.trigger_tick",
        "agent.reclaim_stale_runs",
        "agent.purge_audit_bodies",
        "agent.purge_artifacts",
        # worker 崩溃后的孤儿扩展安装任务收敛（只收敛不重派，安装非幂等）。
        "agent.reclaim_stale_extension_installs",
        # MCP 沙箱孤儿容器清扫（执行进程 kill -9 后 daemon 保留容器）。
        "agent.sweep_orphan_mcp_containers",
        # 大屏 SSE 数据发布（聚合 view_data 推送 screen 频道）。
        "screen.push_data",
        # LP 过期临时权限清理。
        "permission.cleanup_expired",
        # 存储治理：清单采集派发、过期操作/健康采样/根目录变更收敛、
        # 训练临时镜像按阈值清理。
        "node_manager.dispatch_storage_inventory_collection",
        "node_manager.expire_storage_operations",
        "node_manager.expire_storage_health_samples",
        "node_manager.expire_storage_data_root_changes",
        "node_manager.dispatch_docker_builder_prune",
    }
    # 每日摘要按管理员配置的时间点执行，是唯一的内置 cron 任务。
    assert [job["job_id"] for job in cron_jobs] == ["guard.daily_digest"]
    assert cron_jobs[0]["hour"] == 9
    assert cron_jobs[0]["minute"] == 0


def test_builtin_scheduler_jobs_are_declared_by_module_manifests():
    """守门：内置调度任务的真实注册集必须与模块 manifest 声明集完全一致。

    2026-11 审计发现 registration.py 实际注册 40 个内置任务、而各 app
    manifest 只声明 13 个（``validate()`` 只查 manifest 间重复、不交叉
    registration），声明属主缺失长期静默。本测试以 monitoring 的冻结集
    为唯一基准，消灭 manifest / registration / monitoring 三份手抄清单
    之间的漂移（新增任务必须同时更新此两处，且归属 app 的 manifest）。
    """
    from src.apps.core.modules.registry import default_module_registry
    from src.apps.scheduler.services.monitoring import BUILTIN_SCHEDULER_JOBS

    declared = {
        spec.job_id for spec in default_module_registry.scheduler_job_specs()
    }
    builtin = {descriptor.job_id for descriptor in BUILTIN_SCHEDULER_JOBS}

    assert declared == builtin, (
        f"实际注册但未被 manifest 声明: {sorted(builtin - declared)}; "
        f"manifest 声明但未实际注册: {sorted(declared - builtin)}"
    )


@override_settings(
    CACHES={
        "default": {
            "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        }
    },
)
def test_job_lock_release_checks_owner():
    """任务锁释放必须校验持有者，非属主不能释放他人锁。"""
    from src.apps.scheduler.locks import JobLock

    cache.clear()
    owner = JobLock("unit.owner-check", ttl=60)
    other = JobLock("unit.owner-check", ttl=60)

    assert owner.acquire() is True
    assert other.release() is False
    assert cache.get(owner._key) == owner._owner

    assert owner.release() is True
    assert cache.get(owner._key) is None


def test_run_scheduler_command_uses_single_instance_runner():
    """run_scheduler 命令应使用单实例 Runner 并注册全部内置任务。"""
    from src.apps.scheduler.management.commands import run_scheduler as command_module

    instances = []

    class FakeRunner:
        """记录注册任务与运行状态的 Runner 替身。"""

        def __init__(self):
            """初始化任务清单并把实例登记到外部列表。"""
            self.interval_jobs = []
            self.cron_jobs = []
            self.ran = False
            instances.append(self)

        def add_interval_job(self, func, job_id, seconds, *, owner="scheduler"):
            """记录 interval 任务的注册参数。"""
            self.interval_jobs.append({
                "job_id": job_id,
                "seconds": seconds,
                "owner": owner,
            })

        def add_cron_job(self, func, job_id, *, hour="*", minute="0", day_of_week="*", owner="scheduler"):
            """记录 cron 任务的注册参数。"""
            self.cron_jobs.append({
                "job_id": job_id,
                "hour": hour,
                "minute": minute,
                "day_of_week": day_of_week,
                "owner": owner,
            })

        def run_forever(self):
            """标记 Runner 已进入主循环。"""
            self.ran = True

    with (
        patch.object(command_module, "SchedulerRunner", FakeRunner),
        patch.object(command_module, "ensure_preflight_passed", lambda **_kwargs: None),
    ):
        out = StringIO()
        call_command("run_scheduler", stdout=out)

    assert len(instances) == 1
    runner = instances[0]
    assert runner.ran is True
    builtin_job_ids = {
        "package_proxy.maintenance_cleanup",
        "package_proxy.enqueue_recovery",
        "node_manager.alarm_trends",
            "plugin.install_snapshot.retention",
        "plugin.gateway.sweep_expired",
            "node_manager.sweep_stale_online_nodes",
            "node_manager.dispatch_gpu_health_collection",
            "node_manager.expire_gpu_alerts",
            "node_manager.expire_system_operations",
            "node_manager.recover_pending_system_operations",
            "node_manager.retry_system_operation_reservation_releases",
            "node_manager.expire_system_management_operations",
        "node_manager.expire_system_user_operations",
            "node_manager.expire_agent_upgrades",
            "node_manager.expire_diagnostic_artifacts",
            "node_manager.expire_stalled_network_diagnostics",
            "node_manager.expire_system_log_exports",
            "node_manager.expire_system_log_follows",
            "node_manager.expire_maintenance_windows",
            "node_manager.advance_maintenance_drains",
            "node_manager.expire_maintenance_previews",
            "node_manager.cleanup_stale_import_uploads",
            "cluster_maintenance.reconcile_active_runs",
            "command_execution.recover_stale",
            "group_task.sweep_batches",
            "group_task.sweep_owner_validity",
        "guard.outbox_sweep",
        "guard.invalidation_sweep",
        "guard.confirmation_expire",
        "guard.escalation_sweep",
        "guard.inbox_reconcile",
        "guard.backend_health",
        "auth.dispatch_user_session_revocations",
        "drift.run_due_profiles",
        "drift.sweep_stale_runs",
            "file_send.recover_v2_distribution_tasks",
            "file_send.cleanup_temp_uploads",
            "playbook.recover_stale_runs",
            "dashboard.persist_api_call_counts",
            "runtime.reconcile_expired_leases",
            # 外部依赖降级恢复：TDengine 回迁/保留、S3 回迁/登记对账。
            "tdengine.recovery_migrate",
            "tdengine.retention",
            "s3.recovery_migrate",
            "s3.reconcile_registrations",
            "s3.retention_cleanup",
            # Agent 运行时：用量折叠、卡住运行收敛、审计正文与产物清理。
            # 过期审批收敛已移出内置调度，不再注册间隔任务。
            "agent.rollup_usage_hourly",
            "os_package_proxy.maintenance",
            "agent.trigger_tick",
            "agent.reclaim_stale_runs",
            "agent.purge_audit_bodies",
            "agent.purge_artifacts",
            # worker 崩溃后的孤儿扩展安装任务收敛（只收敛不重派，安装非幂等）。
            "agent.reclaim_stale_extension_installs",
            "agent.sweep_orphan_mcp_containers",
            "screen.push_data",
            "permission.cleanup_expired",
            # 存储治理：清单采集派发、过期操作/健康采样/根目录变更收敛、
            # 训练临时镜像按阈值清理。
            "node_manager.dispatch_storage_inventory_collection",
            "node_manager.expire_storage_operations",
            "node_manager.expire_storage_health_samples",
            "node_manager.expire_storage_data_root_changes",
            "node_manager.dispatch_docker_builder_prune",
    }
    registered_job_ids = {job["job_id"] for job in runner.interval_jobs}
    assert builtin_job_ids <= registered_job_ids
    assert registered_job_ids <= builtin_job_ids | {
        "plugin_runtime.scheduler_port_retry"
    }
    # 每日摘要由 Guard 按配置时间注册为 cron，其余内置任务仍为 interval。
    assert [job["job_id"] for job in runner.cron_jobs] == ["guard.daily_digest"]


def test_run_scheduler_once_includes_stale_node_sweep(monkeypatch):
    """单次调度执行必须包含失联节点清扫等收敛动作。"""
    from src.apps.scheduler.management.commands import run_scheduler as command_module

    calls = []

    class FakeNodeTasks:
        """记录被调用节点维护任务的替身。"""

        def handle_alarm_trends(self):
            """记录告警趋势处理调用。"""
            calls.append("alarm_trends")

        def sweep_stale_online_nodes(self):
            """记录失联节点清扫调用并返回清扫数量。"""
            calls.append("sweep_stale_online_nodes")
            return 3

        def expire_agent_upgrades(self):
            """记录 Agent 升级过期处理调用并返回处理数量。"""
            calls.append("expire_agent_upgrades")
            return 0

    monkeypatch.setattr(command_module, "NodeManagerTasks", FakeNodeTasks)
    monkeypatch.setattr(command_module, "ensure_preflight_passed", lambda **_kwargs: None)
    monkeypatch.setattr(command_module, "enqueue_outbox_dispatch", lambda: "guard-task-1")
    monkeypatch.setattr(
        command_module,
        "run_confirmation_expiry_sweep",
        lambda: {"expired": 2, "failed": 0},
    )
    monkeypatch.setattr(command_module, "run_due_drift_profiles", lambda: 0)
    monkeypatch.setattr(command_module, "sweep_stale_drift_runs", lambda: 0)
    monkeypatch.setattr(
        command_module,
        "recover_file_distribution_tasks",
        lambda: type("RecoveryResult", (), {"total_changed": 5})(),
    )
    monkeypatch.setattr(command_module, "recover_stale_playbook_runs", lambda: 0)
    monkeypatch.setattr(command_module, "reconcile_active_runs", lambda: {"reconciled": 0})
    # Agent 收敛任务需要数据库；本用例只验证节点清扫，因此替换成纯函数，
    # 避免让这个测试依赖完整数据库。
    monkeypatch.setattr(
        command_module.agent_maintenance,
        "rollup_hourly",
        lambda **kwargs: type("R", (), {"buckets": 0})(),
    )
    monkeypatch.setattr(command_module.agent_maintenance, "reclaim_stale_runs", lambda **kwargs: 0)
    monkeypatch.setattr(
        command_module.agent_maintenance,
        "reclaim_stale_extension_installs",
        lambda **kwargs: 0,
    )
    monkeypatch.setattr(
        command_module.agent_maintenance, "purge_artifacts", lambda **kwargs: {"expired": 0},
    )
    monkeypatch.setattr(command_module, "sweep_orphan_mcp_containers", lambda: 0)
    monkeypatch.setattr(command_module, "push_screen_data", lambda: 0)

    out = StringIO()
    call_command("run_scheduler", "--once", stdout=out)

    # 站点观测已下沉为插件，--once 不再执行其探测与清理任务。
    assert calls == [
        "alarm_trends",
        "sweep_stale_online_nodes",
        "expire_agent_upgrades",
    ]
    assert "stale_nodes=3" in out.getvalue()
    assert "expired_agent_upgrades=0" in out.getvalue()
    assert "guard_outbox=guard-task-1" in out.getvalue()
    assert "guard_expired={'expired': 2, 'failed': 0}" in out.getvalue()
    assert "mcp_orphans_swept=0" in out.getvalue()
    assert "screen_pushed=0" in out.getvalue()
    assert "file_send_recovered=5" in out.getvalue()
    # Agent 收敛任务在一次性执行里也必须被跑到。
    assert "agent_rollup_buckets=0" in out.getvalue()
    assert "agent_runs_reclaimed=0" in out.getvalue()
    assert "agent_install_reclaimed=0" in out.getvalue()


@override_settings(
    CACHES={
        "default": {
            "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        }
    }
)
def test_get_scheduler_overview_builtin_jobs():
    """调度总览应完整列出内置任务清单且字段齐全。"""
    from src.apps.scheduler.services.monitoring import (
        BUILTIN_SCHEDULER_JOBS,
        get_scheduler_overview,
    )

    cache.clear()
    overview = get_scheduler_overview()

    # 内置任务清单与 run_scheduler 命令注册必须一致；站点观测已下沉为插件，
    # 因此不再出现在主系统内置任务中。
    assert overview["builtin_count"] == len(BUILTIN_SCHEDULER_JOBS)
    assert overview["builtin_count"] >= 42
    builtin_ids = {job["job_id"] for job in overview["jobs"] if job["source"] == "builtin"}
    perm_cleanup = next(job for job in overview["jobs"] if job["job_id"] == "permission.cleanup_expired")
    assert perm_cleanup["owner"] == "permission_manager"
    assert perm_cleanup["schedule"] == "every 300s"
    assert "node_manager.alarm_trends" in builtin_ids
    assert "node_manager.recover_pending_system_operations" in builtin_ids
    assert "node_manager.retry_system_operation_reservation_releases" in builtin_ids
    assert "node_manager.expire_stalled_network_diagnostics" in builtin_ids
    assert "web_status.cleanup" not in builtin_ids
    assert "node_manager.expire_maintenance_windows" in builtin_ids
    assert "node_manager.advance_maintenance_drains" in builtin_ids
    assert "cluster_maintenance.reconcile_active_runs" in builtin_ids
    assert "drift.run_due_profiles" in builtin_ids
    assert "file_send.recover_v2_distribution_tasks" in builtin_ids
    assert "file_send.cleanup_temp_uploads" in builtin_ids
    assert "node_manager.cleanup_stale_import_uploads" in builtin_ids
    assert "playbook.recover_stale_runs" in builtin_ids
    assert "dashboard.persist_api_call_counts" in builtin_ids
    assert "runtime.reconcile_expired_leases" in builtin_ids
    assert overview["runner_active"] is False
    assert overview["running"] == 0
    # 每个任务含必要字段
    sample = next(job for job in overview["jobs"] if job["source"] == "builtin")
    assert {"job_id", "owner", "kind", "schedule", "description", "running"} <= set(sample.keys())


@override_settings(
    CACHES={
        "default": {
            "BACKEND": "django.core.cache.backends.locmem.LocMemCache",
        }
    }
)
def test_get_scheduler_overview_running_job_detected():
    """任务锁存在时总览应把对应任务标记为运行中。"""
    from src.apps.scheduler.locks import JobLock
    from src.apps.scheduler.services.monitoring import get_scheduler_overview

    cache.clear()
    lock = JobLock("node_manager.alarm_trends", ttl=60)
    assert lock.acquire() is True

    overview = get_scheduler_overview()
    alarm_job = next(job for job in overview["jobs"] if job["job_id"] == "node_manager.alarm_trends")
    assert alarm_job["running"] is True
    assert overview["running"] == 1

    lock.release()


def test_scheduler_overview_reads_the_runner_lock_from_raw_redis():
    """总览应直接从原始 Redis 读取 Runner 锁与任务锁状态。"""
    from src.apps.scheduler.services.monitoring import get_scheduler_overview

    redis = MagicMock()
    redis.get.side_effect = lambda key: b"runner-owner" if key == "sm:scheduler:lock:scheduler_runner" else None
    redis.exists.side_effect = lambda key: key == "sm:scheduler:lock:job:node_manager.alarm_trends"
    with patch("src.apps.scheduler.locks.get_redis_client", return_value=redis):
        overview = get_scheduler_overview()
    assert overview["runner_active"]
    assert overview["running"] == 1


def test_scheduler_overview_counts_jobs_from_both_running_schedulers():
    """总览应同时聚合核心与插件两个调度进程的任务计数。"""
    from src.apps.scheduler.services.monitoring import get_scheduler_overview

    redis = MagicMock()
    records = {
        "sm:scheduler:lock:scheduler_runner": b"core-owner",
        "sm:scheduler:lock:plugin_scheduler_port": b"plugin-owner",
        "sm:scheduler:jobs:scheduler_runner:core-owner": b'{"node_manager.alarm_trends":"interval[0:01:00]"}',
        "sm:scheduler:jobs:plugin_scheduler_port:plugin-owner": b'{"plugin:sample:refresh":"interval[0:01:00]"}',
    }
    redis.get.side_effect = records.get
    redis.exists.return_value = 0
    with patch("src.apps.scheduler.locks.get_redis_client", return_value=redis):
        overview = get_scheduler_overview()
    assert (overview["builtin_count"], overview["plugin_count"], overview["total"]) == (1, 1, 2)
    assert overview["jobs"][1]["owner"] == "sample"


def test_scheduler_overview_api_requires_permission(db):
    """未认证访问调度总览 API 应被拒绝（401/403）。"""
    from rest_framework.test import APIClient

    client = APIClient()
    response = client.get("/api/scheduler/overview/")
    assert response.status_code in (401, 403)
