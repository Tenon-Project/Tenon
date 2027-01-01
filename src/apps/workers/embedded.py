"""嵌入式低负载 Worker 运行模式。"""
from __future__ import annotations

import threading

from src.apps.node_manager.workers import (
    start_gateway_stream_consumers,
    stop_gateway_stream_consumers,
)
from src.apps.workers.runner import WorkerRunner
from src.apps.workers.runtime import worker_queue_lanes
from src.apps.workers.task_queue import get_all_handlers


class EmbeddedWorker:
    """在 Django 进程内运行有界数量的 Worker 队列。

    仅用于本地 DEBUG + SQLite 开发环境；生产环境应使用独立 Worker 进程。
    """

    def __init__(
        self,
        queues: list[str] | tuple[str, ...],
        *,
        max_concurrent: int = 2,
        poll_interval: float = 1,
        poll_timeout: int = 1,
    ):
        """按有界队列配置初始化嵌入式 Worker。

        Args:
            queues: 要消费的队列名称序列。
            max_concurrent: 允许并发消费的最大队列数。
            poll_interval: 空闲轮询间隔秒数。
            poll_timeout: 队列认领超时秒数。
        """
        self.queues = tuple(dict.fromkeys(str(q).strip() for q in queues if str(q).strip()))
        self.max_concurrent = max(1, int(max_concurrent or 1))
        self.poll_interval = float(poll_interval or 1)
        self.poll_timeout = int(poll_timeout or 1)
        self.runners: list[WorkerRunner] = []
        self.threads: list[threading.Thread] = []
        self._stream_consumers: list[object] = []
        self._stream_threads: list[threading.Thread] = []
        self.started = False

    def start(self):
        """启动选定队列的守护线程以及网关流消费者。

        Returns:
            当前 ``EmbeddedWorker`` 实例。
        """
        if self.started:
            return self
        handlers = get_all_handlers()
        for queue, lane in worker_queue_lanes(self.queues, max_concurrent=self.max_concurrent):
            runner = WorkerRunner(queue, handlers, poll_timeout=self.poll_timeout)
            name = f"embedded-worker-{queue}" if lane == 1 else f"embedded-worker-{queue}-{lane}"
            thread = threading.Thread(
                target=runner.run,
                name=name,
                daemon=True,
            )
            self.runners.append(runner)
            self.threads.append(thread)
            thread.start()
        stream_consumers, stream_threads = start_gateway_stream_consumers()
        self._stream_consumers.extend(stream_consumers)
        self._stream_threads.extend(stream_threads)
        self.started = True
        return self

    def stop(self, *, join: bool = False, timeout: float | None = None):
        """通知所有嵌入式运行器和流消费者停止。

        Args:
            join: 是否等待 Worker 线程结束。
            timeout: 等待每个线程退出时的可选超时秒数。
        """
        if not self.started:
            return
        for runner in self.runners:
            runner.stop()
        stop_gateway_stream_consumers(
            self._stream_consumers,
            self._stream_threads,
            join=join,
            timeout=timeout,
        )
        if join:
            for thread in self.threads:
                thread.join(timeout=timeout)
        self.started = False


__all__ = ('EmbeddedWorker',)
