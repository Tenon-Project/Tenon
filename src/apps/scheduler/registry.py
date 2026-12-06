from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class SchedulerJob:
    job_id: str
    owner: str
    queue: str


class SchedulerRegistry:
    def __init__(self):
        self._jobs: dict[str, SchedulerJob] = {}

    def register(self, job: SchedulerJob) -> None:
        if job.job_id in self._jobs:
            raise ValueError(f"重复 scheduler job: {job.job_id}")
        self._jobs[job.job_id] = job

    def list_jobs(self) -> tuple[SchedulerJob, ...]:
        return tuple(self._jobs.values())

