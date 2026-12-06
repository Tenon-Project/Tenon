"""Embedded low-load worker mode."""
from __future__ import annotations

import threading

from src.apps.workers.runner import WorkerRunner
from src.apps.workers.task_queue import get_all_handlers


class EmbeddedWorker:
    """Run a bounded set of worker queues inside the Django process.

    This is intended for local DEBUG + SQLite development only. Production
    should use standalone worker processes.
    """

    def __init__(
        self,
        queues: list[str] | tuple[str, ...],
        *,
        max_concurrent: int = 2,
        poll_interval: float = 1,
        poll_timeout: int = 1,
    ):
        self.queues = tuple(dict.fromkeys(str(q).strip() for q in queues if str(q).strip()))
        self.max_concurrent = max(1, int(max_concurrent or 1))
        self.poll_interval = float(poll_interval or 1)
        self.poll_timeout = int(poll_timeout or 1)
        self.runners: list[WorkerRunner] = []
        self.threads: list[threading.Thread] = []
        self.started = False

    def start(self):
        if self.started:
            return self
        handlers = get_all_handlers()
        selected_queues = self.queues[:self.max_concurrent]
        for queue in selected_queues:
            runner = WorkerRunner(queue, handlers, poll_timeout=self.poll_timeout)
            thread = threading.Thread(
                target=runner.run,
                name=f"embedded-worker-{queue}",
                daemon=True,
            )
            self.runners.append(runner)
            self.threads.append(thread)
            thread.start()
        self.started = True
        return self

    def stop(self, *, join: bool = False, timeout: float | None = None):
        if not self.started:
            return
        for runner in self.runners:
            runner.stop()
        if join:
            for thread in self.threads:
                thread.join(timeout=timeout)
        self.started = False


__all__ = ('EmbeddedWorker',)
