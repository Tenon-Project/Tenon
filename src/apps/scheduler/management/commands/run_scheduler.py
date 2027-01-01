from django.core.management.base import BaseCommand

from src.apps.core.preflight import PreflightBlockingError, ensure_preflight_passed, format_report
from src.apps.core.runtime_startup import initialize_runtime_state_once
from src.apps.core.guard.services.backend_health import sweep_backend_health
from src.apps.core.guard.tasks import (
    enqueue_outbox_dispatch,
    run_confirmation_expiry_sweep,
)
from src.apps.agent.services import maintenance as agent_maintenance
from src.apps.agent.services.mcp_sandbox import sweep_orphan_mcp_containers
from src.apps.screen.sse import push_screen_data
from src.apps.cluster_maintenance.tasks import reconcile_active_runs
from src.apps.group.drift.scheduler import run_due_drift_profiles, sweep_stale_drift_runs
from src.apps.group.file_send.recovery import recover_file_distribution_tasks
from src.apps.group.playbook.tasks import recover_stale_playbook_runs
from src.apps.node_manager.tasks import tasks as NodeManagerTasks
from src.apps.scheduler.registration import register_builtin_scheduler_jobs
from src.apps.scheduler.runner import SchedulerRunner


def _load_enabled_plugins() -> None:
    """加载已启用的插件，以便其声明的 scheduler_jobs 注册到调度适配器。"""
    from src.apps.plugin.startup import load_plugins_once

    load_plugins_once()


def _start_plugin_scheduler_adapter(command) -> bool:
    """启动插件调度生产者并返回是否成功取得单实例锁。

    Args:
        command: 用于输出状态提示的管理命令实例。

    Returns:
        bool: 插件调度适配器成功启动时返回 ``True``，否则返回 ``False``。
    """
    from src.apps.plugin.core.port_adapters import SchedulerPortAdapter

    started = bool(SchedulerPortAdapter.default().start())
    if started:
        command.stdout.write(command.style.SUCCESS("SchedulerPortAdapter 已启动"))
    else:
        command.stdout.write(command.style.WARNING(
            "SchedulerPortAdapter 未启动：另一实例持有单实例锁"
        ))
    return started


def _stop_plugin_scheduler_adapter() -> None:
    """在独立调度器退出时释放插件调度锁并停止后台线程。"""
    from src.apps.plugin.core.port_adapters import SchedulerPortAdapter

    SchedulerPortAdapter.default().stop()


def _register_plugin_scheduler_retry(runner: SchedulerRunner, command) -> None:
    """在初期未抢到插件调度锁时注册周期性重试任务。

    Args:
        runner: 当前宿主 ``SchedulerRunner`` 实例。
        command: 用于输出状态提示的管理命令实例。
    """
    job_id = "plugin_runtime.scheduler_port_retry"

    def retry_start() -> None:
        """尝试启动 ``SchedulerPortAdapter``，成功后移除该重试任务。"""
        try:
            if _start_plugin_scheduler_adapter(command):
                runner.remove_job(job_id)
        except Exception as exc:
            command.stdout.write(command.style.WARNING(
                f"SchedulerPortAdapter 重试启动失败: {exc}"
            ))

    runner.add_interval_job(
        retry_start,
        job_id,
        5,
        owner="plugin-runtime",
    )


class Command(BaseCommand):
    """运行独立 Tenon 调度器进程的 Django 管理命令。"""

    help = "Run Tenon scheduler."

    def add_arguments(self, parser):
        """注册调度器管理命令的命令行参数。

        Args:
            parser: Django 命令运行器传入的参数解析器。
        """
        parser.add_argument(
            "--once",
            action="store_true",
            help="Run one pass of short scheduler jobs and exit.",
        )

    def handle(self, *args, **options):
        """执行启动前依赖检查，并运行一次性收敛或常驻调度循环。

        Args:
            *args: Django 透传的位置参数。
            **options: 解析后的命令行选项（支持 ``once``）。

        Raises:
            PreflightBlockingError: 必需外部依赖未通过启动前检查时抛出。
        """
        # Compose 直接调用本命令而不经过 docker-entrypoint，因此在此自带 fail-fast 检查。
        try:
            ensure_preflight_passed()
        except PreflightBlockingError as exc:
            self.stderr.write(format_report(exc.report))
            self.stderr.write(str(exc))
            raise

        initialize_runtime_state_once()
        if options["once"]:
            node_tasks = NodeManagerTasks()
            node_tasks.handle_alarm_trends()
            stale_transitioned = node_tasks.sweep_stale_online_nodes()
            expired_agent_upgrades = node_tasks.expire_agent_upgrades()
            guard_outbox = enqueue_outbox_dispatch()
            guard_expired = run_confirmation_expiry_sweep()
            guard_backends = sweep_backend_health()
            drift_triggered = run_due_drift_profiles()
            drift_swept = sweep_stale_drift_runs()
            file_send_recovery = recover_file_distribution_tasks()
            playbook_recovered = recover_stale_playbook_runs()
            cluster_maintenance = reconcile_active_runs()
            # 在一次性执行模式下同步运行 Agent 收敛任务，便于快速恢复。
            agent_rollup = agent_maintenance.rollup_hourly()
            agent_reclaimed = agent_maintenance.reclaim_stale_runs()
            agent_install_reclaimed = agent_maintenance.reclaim_stale_extension_installs()
            mcp_orphans_swept = sweep_orphan_mcp_containers()
            screen_pushed = push_screen_data()
            agent_purged = agent_maintenance.purge_artifacts()
            self.stdout.write(self.style.SUCCESS(
                "scheduler one-shot complete: "
                f"stale_nodes={stale_transitioned}, "
                f"expired_agent_upgrades={expired_agent_upgrades}, "
                f"guard_outbox={guard_outbox}, guard_expired={guard_expired}, "
                f"guard_backends={guard_backends}, "
                f"drift_triggered={drift_triggered}, drift_swept={drift_swept}, "
                f"file_send_recovered={file_send_recovery.total_changed}, "
                f"playbook_recovered={playbook_recovered}, "
                f"cluster_maintenance={cluster_maintenance}, "
                f"agent_rollup_buckets={agent_rollup.buckets}, "
                f"agent_runs_reclaimed={agent_reclaimed}, "
                f"agent_install_reclaimed={agent_install_reclaimed}, "
                f"mcp_orphans_swept={mcp_orphans_swept}, "
                f"screen_pushed={screen_pushed}, "
                f"agent_artifacts_purged={agent_purged['expired']}"
            ))
            return

        runner = SchedulerRunner()
        _load_enabled_plugins()

        # 驱动插件 scheduler_jobs：SchedulerPortAdapter 将任务投递到 plugin-scheduler 队列，
        # 由独立的 run_worker 进程消费。
        plugin_scheduler_started = False
        try:
            plugin_scheduler_started = _start_plugin_scheduler_adapter(self)
        except Exception as exc:
            self.stdout.write(self.style.WARNING(f"SchedulerPortAdapter 启动失败: {exc}"))
        if not plugin_scheduler_started:
            _register_plugin_scheduler_retry(runner, self)

        register_builtin_scheduler_jobs(runner)
        self.stdout.write(self.style.SUCCESS("Tenon scheduler starting"))
        from src.apps.audit.services.delivery import start_if_enabled, stop_if_running

        try:
            start_if_enabled()
            runner.run_forever()
        finally:
            try:
                _stop_plugin_scheduler_adapter()
            finally:
                stop_if_running()
