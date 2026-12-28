"""Worker 运行时辅助模块。

统一解析 Worker 运行模式，并在开发环境需要时启动嵌入式 Worker。
"""
from __future__ import annotations

import os
import threading
from typing import TYPE_CHECKING

from django.conf import settings

from src.util.logger import Log

if TYPE_CHECKING:
    from src.apps.scheduler.runner import SchedulerRunner


VALID_WORKER_MODES = {"standalone", "embedded", "disabled"}
DEFAULT_EMBEDDED_QUEUES = (
    "default",
    "message-browser-push",
    "telemetry",
    "node-results",
    "node-install",
    "command_dispatch",
    "cluster_actions",
    "group_task",
    "drift",
    "file_distribution",
    "playbook",
    "approval",
    "container_image",
    "plugin-scheduler",
    "workspace-renewals",
    "workspace-previews",
    "workspace-preview-operations",
    "workspace-preview-renewals",
    "plugin-devtools",
    "mcp",
    "package_proxy",
    "package_download",
    "package_index",
)
DEFAULT_STANDALONE_QUEUES = (
    "default",
    "message-browser-push",
    "telemetry",
    "node-results",
    "node-install",
    "command_dispatch",
    "cluster_actions",
    "group_task",
    "drift",
    "file_distribution",
    "playbook",
    "approval",
    "container_image",
    "plugin-scheduler",
    "workspace-renewals",
    "workspace-previews",
    "workspace-preview-operations",
    "workspace-preview-renewals",
    "plugin-devtools",
    "mcp",
    "package_proxy",
    "package_download",
    "package_index",
)
_embedded_scheduler_lock = threading.Lock()
_embedded_scheduler: SchedulerRunner | None = None


def resolve_worker_mode() -> str:
    """解析 Worker 运行模式。

    显式环境变量优先：
    - ``standalone``：仅使用独立 ``run_worker`` 进程。
    - ``embedded``：在当前 Django 进程内启动有界后台 Worker。
    - ``disabled``：不启动任何 Worker。

    未显式配置时，本地 SQLite + DEBUG 开发环境默认启用 ``embedded``，
    其余环境默认 ``standalone``。

    Returns:
        ``"standalone"``、``"embedded"`` 或 ``"disabled"`` 之一。
    """
    configured = os.getenv("TENON_WORKER_MODE", "").strip().lower()
    if configured:
        if configured in VALID_WORKER_MODES:
            return configured
        Log.warning(f"[WorkerRuntime] 非法 TENON_WORKER_MODE={configured!r}，回退到自动判断")

    default_engine = str(settings.DATABASES.get("default", {}).get("ENGINE", "") or "")
    if settings.DEBUG and default_engine.endswith("sqlite3"):
        return "embedded"
    return "standalone"


def resolve_embedded_worker_queues() -> tuple[str, ...]:
    """解析嵌入式 Worker 要消费的队列列表。

    当 ``TENON_EMBEDDED_WORKER_QUEUES`` 未设置或为空时默认返回 ``DEFAULT_EMBEDDED_QUEUES``。

    Returns:
        非空队列名称元组。
    """
    raw = os.getenv("TENON_EMBEDDED_WORKER_QUEUES", "").strip()
    if not raw:
        return DEFAULT_EMBEDDED_QUEUES

    queues = tuple(queue for queue in (item.strip() for item in raw.split(",")) if queue)
    return queues or DEFAULT_EMBEDDED_QUEUES


def get_worker_runtime_snapshot() -> dict:
    """返回 Worker 运行模式配置快照，供管理页面只读展示。

    Returns:
        包含运行模式、嵌入式队列列表、并发数与轮询参数的字典。
    """
    return {
        "mode": resolve_worker_mode(),
        "embedded_queues": list(resolve_embedded_worker_queues()),
        "embedded_max_concurrent": int(os.getenv("TENON_EMBEDDED_WORKER_MAX_CONCURRENT", "2") or 2),
        "embedded_poll_interval": float(os.getenv("TENON_EMBEDDED_WORKER_POLL_INTERVAL", "1") or 1),
        "embedded_poll_timeout": int(os.getenv("TENON_EMBEDDED_WORKER_POLL_TIMEOUT", "1") or 1),
    }


def start_embedded_builtin_scheduler_if_needed() -> SchedulerRunner | None:
    """在 embedded 模式下启动主系统内置调度器。

    插件 ``SchedulerPortAdapter`` 仅负责插件清单声明的任务；节点离线
    清扫、审批过期等主系统任务由此处统一启动。进程内锁与 Redis 单实例锁
    共同防止 Django 自动重载或多进程部署重复执行。

    Returns:
        已启动或已存在的 ``SchedulerRunner`` 实例；跳过或未取得锁时返回 ``None``。
    """
    global _embedded_scheduler

    if resolve_worker_mode() != "embedded":
        return None

    with _embedded_scheduler_lock:
        if _embedded_scheduler is not None:
            return _embedded_scheduler

        from src.apps.scheduler.registration import register_builtin_scheduler_jobs
        from src.apps.scheduler.runner import SchedulerRunner

        scheduler = SchedulerRunner()
        register_builtin_scheduler_jobs(scheduler)
        if not scheduler.start_background():
            Log.info("[WorkerRuntime] 主系统调度器未启动：已有其他实例持有锁")
            return None

        _embedded_scheduler = scheduler
        Log.info("[WorkerRuntime] 主系统内置调度器已随 embedded worker 启动")
        return scheduler


def start_embedded_worker_if_needed():
    """按当前解析出的运行模式启动嵌入式 Worker。

    Returns:
        已启动的 ``EmbeddedWorker`` 实例；当前模式不需要时返回 ``None``。
    """
    mode = resolve_worker_mode()
    if mode != "embedded":
        Log.info(f"[WorkerRuntime] worker mode={mode}，跳过 embedded worker 启动")
        return None

    from src.apps.workers.embedded import EmbeddedWorker

    queues = resolve_embedded_worker_queues()
    # 嵌入式 Worker 默认 max_concurrent=2，仅消费前两个队列。为保障
    # plugin-scheduler（各插件清单声明的调度任务）等队列被及时消费，
    # 至少为每个声明队列分配一个线程。
    default_max_concurrent = max(len(queues), 2)
    worker = EmbeddedWorker(
        list(queues),
        max_concurrent=int(os.getenv("TENON_EMBEDDED_WORKER_MAX_CONCURRENT", str(default_max_concurrent)) or default_max_concurrent),
        poll_interval=float(os.getenv("TENON_EMBEDDED_WORKER_POLL_INTERVAL", "1") or 1),
        poll_timeout=int(os.getenv("TENON_EMBEDDED_WORKER_POLL_TIMEOUT", "1") or 1),
    )
    worker.start()
    Log.info(f"[WorkerRuntime] embedded worker 已启动: queues={list(queues)} max_concurrent={worker.max_concurrent}")

    # 在 embedded 模式下同时启动 SchedulerPortAdapter 内部调度器，驱动各插件
    # manifest 声明的 scheduler_jobs。按 AGENTS.md 约束，AppConfig.ready()
    # 不得启动调度，此处由 Worker 运行时统一启动。
    scheduler_started = False
    if "plugin-scheduler" in queues:
        try:
            from src.apps.plugin.core.port_adapters import SchedulerPortAdapter
            SchedulerPortAdapter.default().start()
            scheduler_started = True
        except Exception as exc:
            Log.error(f"[WorkerRuntime] SchedulerPortAdapter 启动失败: {exc}")
    if scheduler_started:
        Log.info("[WorkerRuntime] SchedulerPortAdapter 已随 embedded worker 启动")
    start_embedded_builtin_scheduler_if_needed()
    return worker
