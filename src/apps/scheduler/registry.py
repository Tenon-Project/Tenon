from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class SchedulerJob:
    """按任务 ID、归属模块与队列标识已注册调度任务的不可变记录。"""

    job_id: str
    owner: str
    queue: str


class SchedulerRegistry:
    """以 ``job_id`` 为键的内存调度任务注册表。

    注册时拒绝重复 ID，且已注册条目不支持移除。
    """

    def __init__(self):
        """初始化空注册表。"""
        self._jobs: dict[str, SchedulerJob] = {}

    def register(self, job: SchedulerJob) -> None:
        """将 ``job`` 注册到注册表。

        Args:
            job: 待注册的不可变调度任务描述符。

        Raises:
            ValueError: 相同 ``job_id`` 已存在时抛出。
        """
        if job.job_id in self._jobs:
            raise ValueError(f"重复 scheduler job: {job.job_id}")
        self._jobs[job.job_id] = job

    def list_jobs(self) -> tuple[SchedulerJob, ...]:
        """按注册顺序以不可变元组返回全部已注册任务。

        Returns:
            tuple[SchedulerJob, ...]: 已注册任务的快照元组。
        """
        return tuple(self._jobs.values())

