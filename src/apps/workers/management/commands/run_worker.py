"""run_worker — 启动只消费任务队列的独立 Worker 进程。

用法:
    python manage.py run_worker                          # 默认消费全部主系统与插件基础队列
    python manage.py run_worker --queue telemetry        # 只消费 telemetry
    python manage.py run_worker --queue files,plugin     # 消费多个队列
"""
import signal
import threading
from django.core.management.base import BaseCommand
from src.apps.core.preflight import PreflightBlockingError, ensure_preflight_passed, format_report
from src.apps.core.runtime_startup import initialize_runtime_state_once
from src.apps.node_manager.workers import (
    start_gateway_stream_consumers,
    stop_gateway_stream_consumers,
)
from src.apps.workers.runtime import DEFAULT_STANDALONE_QUEUES, worker_queue_lanes
from src.apps.workers.runner import WorkerRunner
from src.apps.workers.task_queue import get_all_handlers


def _load_enabled_plugins() -> None:
    """加载已启用插件，使插件 Worker 处理器在独立进程中可用。"""
    from src.apps.plugin.startup import load_plugins_once

    load_plugins_once()


def _start_host_process_supervisor():
    """启用设备代理时启动后台监管器并等待取得 leader 锁。

    Returns:
        已启动的 ``HostProcessSupervisor`` 实例；未启用或启动失败时返回 ``None``。
    """
    from src.apps.core.host_process.config import is_host_device_agent_enabled
    from src.apps.core.host_process.supervisor import HostProcessSupervisor

    if not is_host_device_agent_enabled():
        return None
    supervisor = HostProcessSupervisor()
    if not supervisor.start():
        return None
    return supervisor


class Command(BaseCommand):
    """运行独立 Tenon Worker 队列的 Django 管理命令。"""

    help = "Run Tenon worker queues"

    def add_arguments(self, parser):
        """注册队列选择与轮询超时的命令行参数。

        Args:
            parser: Django 管理命令参数解析器。
        """
        parser.add_argument(
            "--queue",
            default=",".join(DEFAULT_STANDALONE_QUEUES),
            help="逗号分隔的队列名",
        )
        parser.add_argument(
            "--poll-timeout",
            type=int,
            default=5,
            help="BRPOP 超时秒数（默认: 5）",
        )

    def handle(self, *args, **options):
        """执行启动前检查、加载插件并启动 Worker 与流消费者线程。

        Args:
            *args: 未使用的位置参数。
            **options: 已解析的命令选项（含 ``queue`` 与 ``poll_timeout``）。

        Raises:
            PreflightBlockingError: 必需外部依赖检查失败时抛出。
        """
        # 启动前外部依赖检查：compose 里 worker 直跑本命令、不经 docker-entrypoint，
        # 必须自带 fail-fast（必需依赖不可用即退出，容器重启策略会接管重试）。
        try:
            ensure_preflight_passed()
        except PreflightBlockingError as exc:
            self.stderr.write(format_report(exc.report))
            self.stderr.write(str(exc))
            raise

        queues = [q.strip() for q in options["queue"].split(",") if q.strip()]
        if "plugin-scheduler" in queues:
            missing = [q for q in ("plugin-execution", "plugin-cleanup", "plugin-materialization") if q not in queues]
            if missing:
                queues.extend(missing)
                self.stdout.write(f"插件调度附加消费队列: {missing}")
        poll_timeout = options["poll_timeout"]
        initialize_runtime_state_once()
        _load_enabled_plugins()
        from src.apps.audit.services.delivery import start_if_enabled, stop_if_running
        start_if_enabled()
        handlers = get_all_handlers()

        if not handlers:
            self.stdout.write(self.style.WARNING("没有注册任何任务处理器，请确保在启动前导入 handler 模块。"))

        self.stdout.write(f"启动 worker，队列: {queues}")

        supervisor = _start_host_process_supervisor()
        if supervisor is not None:
            self.stdout.write("HostProcessSupervisor 已启动（后台竞选设备代理 leader）")

        runners = []
        threads = []
        for queue, lane in worker_queue_lanes(queues):
            runner = WorkerRunner(queue, handlers, poll_timeout=poll_timeout)
            runners.append(runner)
            name = f"worker-{queue}" if lane == 1 else f"worker-{queue}-{lane}"
            t = threading.Thread(target=runner.run, name=name, daemon=True)
            threads.append(t)
            t.start()

        stream_consumers, stream_threads = start_gateway_stream_consumers()
        threads.extend(stream_threads)

        def shutdown(*_):
            """停止全部 Worker 运行器、网关流消费者与后台监管器。"""
            self.stdout.write("收到停止信号，正在关闭...")
            for r in runners:
                r.stop()
            stop_gateway_stream_consumers(stream_consumers, stream_threads)
            if supervisor is not None:
                supervisor.stop()

        signal.signal(signal.SIGTERM, shutdown)
        signal.signal(signal.SIGINT, shutdown)

        try:
            for t in threads:
                t.join()
        finally:
            stop_if_running()
            stop_gateway_stream_consumers(stream_consumers, stream_threads)
            if supervisor is not None:
                supervisor.stop()
