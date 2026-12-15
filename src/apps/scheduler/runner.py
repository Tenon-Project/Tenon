"""Scheduler runner — 带 misfire 策略和单实例锁的调度器运行器。"""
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
    """调度器 misfire 处理策略。"""
    coalesce: bool = True
    max_instances: int = 1
    misfire_grace_time: int = 60


DEFAULT_MISFIRE = MisfirePolicy()


@dataclass(frozen=True)
class _RegisteredJob:
    kind: str
    job_id: str
    func: Callable
    owner: str
    seconds: int | None = None
    hour: int | str = "*"
    minute: int | str = "0"
    day_of_week: int | str = "*"


class SchedulerRunner:
    """带单实例锁和 misfire 策略的调度器运行器。"""

    def __init__(
        self,
        registry: SchedulerRegistry | None = None,
        misfire: MisfirePolicy | None = None,
        lock_ttl: int = 120,
    ):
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
        """注册一个 interval 类型的 job。"""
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
        """注册一个 cron 类型的 job。"""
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
        """移除已注册的 job。返回 True 表示当前 runner 中存在过该 job。"""
        existed = self._jobs.pop(job_id, None) is not None
        if self._scheduler is not None:
            try:
                self._scheduler.remove_job(job_id)
                existed = True
            except JobLookupError:
                return existed
        return existed

    def _schedule_job(self, job: _RegisteredJob) -> None:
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
        """包装 job：加锁 + DB 连接检查。"""
        def wrapper():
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
        """尝试获取锁并启动调度器。返回 True 表示成功启动。"""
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
        """启动非阻塞调度器，并持续续租单实例锁。

        embedded worker 使用该入口，避免阻塞 ASGI 进程，同时不接管宿主
        进程的信号处理器。独立 ``run_scheduler`` 命令可显式传入 ``True``。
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
        """以固定频率续租调度器单实例锁，失效后安全停止。"""
        while not self._refresh_stop_event.wait(30):
            if not self._running:
                return
            if not self._lock.refresh():
                Log.warning("Scheduler: lock refresh failed, another instance may have taken over")
                self.stop()
                return
            self._record_jobs()

    def _record_jobs(self) -> None:
        scheduler = self._scheduler
        if scheduler is not None:
            self._lock.record_jobs({job.id: str(job.trigger) for job in scheduler.get_jobs()})

    def run_forever(self) -> None:
        """启动调度器并阻塞运行。"""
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
        """停止调度器并释放锁。"""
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
