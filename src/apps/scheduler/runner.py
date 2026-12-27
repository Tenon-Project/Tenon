"""带错峰策略与单实例锁的调度器运行器。"""
from __future__ import annotations

import signal
import threading
import time
from dataclasses import dataclass
from typing import Callable

from apscheduler.jobstores.base import JobLookupError
from apscheduler.schedulers.background import BackgroundScheduler
from apscheduler.triggers.cron import CronTrigger
from apscheduler.triggers.interval import IntervalTrigger
from django.db import connection

from src.apps.scheduler.locks import SchedulerLock, JobLock
from src.apps.scheduler.registry import SchedulerJob, SchedulerRegistry
from src.util.logger import Log


@dataclass(frozen=True)
class MisfirePolicy:
    """调度器的错峰（misfire）处理策略。"""
    coalesce: bool = True
    max_instances: int = 1
    misfire_grace_time: int = 60


DEFAULT_MISFIRE = MisfirePolicy()


@dataclass(frozen=True)
class _RegisteredJob:
    """记录已添加任务触发配置的内部描述符。

    ``kind`` 为 ``"interval"`` 或 ``"cron"``；间隔任务使用 ``seconds``，
    cron 任务使用 ``hour``、``minute`` 和 ``day_of_week``。
    """

    kind: str
    job_id: str
    func: Callable
    owner: str
    seconds: int | None = None
    hour: int | str = "*"
    minute: int | str = "0"
    day_of_week: int | str = "*"


class SchedulerRunner:
    """带单实例锁和错峰策略的调度器运行器。"""

    def __init__(
        self,
        registry: SchedulerRegistry | None = None,
        misfire: MisfirePolicy | None = None,
        lock_ttl: int = 120,
    ):
        """使用可选的注册表和错峰策略初始化调度器运行器。

        Args:
            registry: 可选任务注册表；省略时新建实例。
            misfire: 可选错峰策略；默认使用 ``DEFAULT_MISFIRE``。
            lock_ttl: 单实例 Redis 锁 TTL（秒）。
        """
        self.registry = registry or SchedulerRegistry()
        self.misfire = misfire or DEFAULT_MISFIRE
        self._lock = SchedulerLock("scheduler_runner", ttl=lock_ttl)
        self._scheduler: BackgroundScheduler | None = None
        self._running = False
        self._lock_acquired = False
        self._jobs: dict[str, _RegisteredJob] = {}
        self._refresh_stop_event = threading.Event()
        self._refresh_thread: threading.Thread | None = None

    def add_interval_job(
        self,
        func: Callable,
        job_id: str,
        seconds: int,
        *,
        owner: str = "scheduler",
    ) -> None:
        """注册按固定间隔触发的任务。

        Args:
            func: 每次触发时调用的无参可调用对象。
            job_id: 唯一任务标识。
            seconds: 触发间隔秒数。
            owner: 任务归属模块或子系统名。
        """
        self.registry.register(SchedulerJob(job_id=job_id, owner=owner, queue="default"))
        job = _RegisteredJob(
            kind="interval",
            job_id=job_id,
            func=func,
            owner=owner,
            seconds=int(seconds),
        )
        self._jobs[job_id] = job
        self._schedule_job(job)

    def add_cron_job(
        self,
        func: Callable,
        job_id: str,
        *,
        hour: int | str = "*",
        minute: int | str = "0",
        day_of_week: int | str = "*",
        owner: str = "scheduler",
    ) -> None:
        """注册按 cron 表达式触发的任务。

        Args:
            func: 匹配 cron 表达式时调用的无参可调用对象。
            job_id: 唯一任务标识。
            hour: cron 小时字段。
            minute: cron 分钟字段。
            day_of_week: cron 星期字段。
            owner: 任务归属模块或子系统名。
        """
        self.registry.register(SchedulerJob(job_id=job_id, owner=owner, queue="default"))
        job = _RegisteredJob(
            kind="cron",
            job_id=job_id,
            func=func,
            owner=owner,
            hour=hour,
            minute=minute,
            day_of_week=day_of_week,
        )
        self._jobs[job_id] = job
        self._schedule_job(job)

    def remove_job(self, job_id: str) -> bool:
        """从运行器与活动调度器中移除指定任务。

        Args:
            job_id: 待移除的任务标识。

        Returns:
            bool: 若当前运行器中曾存在该任务则返回 ``True``，否则返回 ``False``。
        """
        existed = self._jobs.pop(job_id, None) is not None
        if self._scheduler is not None:
            try:
                self._scheduler.remove_job(job_id)
                existed = True
            except JobLookupError:
                return existed
        return existed

    def _schedule_job(self, job: _RegisteredJob) -> None:
        """将已登记的任务描述符挂载到活动 APScheduler 实例。

        Args:
            job: 内部已注册任务描述符。
        """
        if self._scheduler is None:
            return
        if job.kind == "interval":
            trigger = IntervalTrigger(seconds=int(job.seconds or 0))
        else:
            trigger = CronTrigger(
                hour=job.hour,
                minute=job.minute,
                day_of_week=job.day_of_week,
            )
        self._scheduler.add_job(
            self._wrap_job(job.job_id, job.func),
            trigger,
            id=job.job_id,
            replace_existing=True,
            coalesce=self.misfire.coalesce,
            max_instances=self.misfire.max_instances,
            misfire_grace_time=self.misfire.misfire_grace_time,
        )

    def _wrap_job(self, job_id: str, func: Callable) -> Callable:
        """为任务可调用对象包装幂等锁和数据库连接健康检查。

        Args:
            job_id: 用于加锁和记录日志的唯一任务标识。
            func: 底层无参任务函数。

        Returns:
            Callable: 可安全注册到 APScheduler 的包装函数。
        """
        def wrapper():
            """持有 ``JobLock`` 执行底层任务。"""
            lock = JobLock(job_id)
            with lock.guard() as can_run:
                if not can_run:
                    Log.info(f"Scheduler: job {job_id} already running, skipping")
                    return
                try:
                    connection.close_if_unusable_or_obsolete()
                    if connection.connection is None:
                        connection.ensure_connection()
                except Exception as exc:
                    Log.warning(f"Scheduler: DB connection check failed before job {job_id}: {exc}")
                try:
                    func()
                except Exception as e:
                    Log.error(f"Scheduler: job {job_id} failed: {e}")
        return wrapper

    def start(self, *, install_signal_handlers: bool = True) -> bool:
        """获取单实例锁并初始化后台调度器。

        Args:
            install_signal_handlers: 是否将 ``SIGTERM`` 与 ``SIGINT`` 绑定至 ``stop()``。

        Returns:
            bool: 成功持锁并初始化调度器时返回 ``True``，否则返回 ``False``。
        """
        if not self._lock.acquire():
            holder = self._lock.current_owner()
            Log.info(
                "Scheduler: another instance holds the lock, exiting "
                f"(holder={holder or 'unknown'} self={self._lock.owner})"
            )
            return False

        self._lock_acquired = True
        self._running = True
        self._scheduler = BackgroundScheduler()
        for job in self._jobs.values():
            self._schedule_job(job)
        if install_signal_handlers:
            signal.signal(signal.SIGTERM, lambda *_: self.stop())
            signal.signal(signal.SIGINT, lambda *_: self.stop())
        Log.info(f"Scheduler: started with single-instance lock, jobs={len(self._jobs)}")
        return True

    def start_background(self, *, install_signal_handlers: bool = False) -> bool:
        """非阻塞启动调度器，并在后台线程持续续租单实例锁。

        供嵌入式 worker 使用以避免阻塞 ASGI 进程及接管信号处理器；独立
        ``run_scheduler`` 命令传入 ``True``。

        Args:
            install_signal_handlers: 是否将 ``SIGTERM`` 与 ``SIGINT`` 绑定至 ``stop()``。

        Returns:
            bool: 启动成功返回 ``True``，否则返回 ``False``。
        """
        if not self.start(install_signal_handlers=install_signal_handlers):
            return False

        assert self._scheduler is not None
        try:
            self._scheduler.start()
            self._record_jobs()
            self._refresh_stop_event.clear()
            self._refresh_thread = threading.Thread(
                target=self._refresh_lock_loop,
                name="scheduler-lock-refresh",
                daemon=True,
            )
            self._refresh_thread.start()
        except Exception as exc:
            Log.error(f"Scheduler: background start failed: {exc}")
            self.stop()
            return False
        return True

    def _refresh_lock_loop(self) -> None:
        """按固定周期续租单实例锁，续租失败时安全停止调度器。"""
        while not self._refresh_stop_event.wait(30):
            if not self._running:
                return
            if not self._lock.refresh():
                Log.warning("Scheduler: lock refresh failed, another instance may have taken over")
                self.stop()
                return
            self._record_jobs()

    def _record_jobs(self) -> None:
        """通过锁持有者键将活动 APScheduler 任务触发器发布到 Redis。"""
        scheduler = self._scheduler
        if scheduler is not None:
            self._lock.record_jobs({job.id: str(job.trigger) for job in scheduler.get_jobs()})

    def run_forever(self) -> None:
        """以后台模式启动调度器并阻塞等待直至停止。"""
        if not self.start_background(install_signal_handlers=True):
            return
        try:
            while self._running:
                time.sleep(1)
        except KeyboardInterrupt:
            Log.info("Scheduler: interrupted")
        finally:
            self.stop()

    def stop(self) -> None:
        """停止续租线程、关闭 APScheduler 并释放单实例锁。"""
        self._running = False
        self._refresh_stop_event.set()
        refresh_thread = self._refresh_thread
        if refresh_thread is not None and refresh_thread is not threading.current_thread():
            refresh_thread.join(timeout=1)
        self._refresh_thread = None
        scheduler = self._scheduler
        self._scheduler = None
        if scheduler:
            try:
                scheduler.shutdown(wait=False)
            except Exception as exc:
                Log.warning(f"Scheduler: shutdown failed: {exc}")
        if self._lock_acquired:
            released = self._lock.release()
            self._lock_acquired = False
            if released:
                Log.info("Scheduler: single-instance lock released")
            else:
                Log.warning("Scheduler: failed to release single-instance lock")
        Log.info("Scheduler: stopped")
