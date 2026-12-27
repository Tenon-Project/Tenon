"""SchedulerPort — 通用调度端口

让插件以声明式方式注册周期性任务。
调度命中时不会内联执行 payload，而是将任务投递到 Worker 队列。
所有任务通过 ``plugin:<plugin_id>:<job_id>`` 命名空间注册到调度器。

每个 ``SchedulerJobSpec`` 都是 frozen dataclass，跨插件契约必须是不可变 DTO（AGENTS.md）。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Mapping, Protocol, Union


@dataclass(frozen=True)
class IntervalSchedule:
    """固定间隔调度：每 ``seconds`` 秒触发一次。"""
    seconds: int

    def __post_init__(self):
        """校验间隔秒数为不小于 1 的整数。"""
        if not isinstance(self.seconds, int) or isinstance(self.seconds, bool):
            raise ValueError("IntervalSchedule.seconds 必须是 int")
        if self.seconds < 1:
            raise ValueError("IntervalSchedule.seconds 必须 >= 1")


@dataclass(frozen=True)
class CronSchedule:
    """cron 表达式调度。"""
    hour: str = "*"
    minute: str = "0"
    day_of_week: str = "*"

    def __post_init__(self):
        """校验 cron 各字段均为非空字符串。"""
        for field_name, value in (
            ("hour", self.hour),
            ("minute", self.minute),
            ("day_of_week", self.day_of_week),
        ):
            if not isinstance(value, str):
                raise ValueError(f"CronSchedule.{field_name} 必须是 str")
            if not value.strip():
                raise ValueError(f"CronSchedule.{field_name} 不能为空")


SchedulerSchedule = Union[IntervalSchedule, CronSchedule]


@dataclass(frozen=True)
class SchedulerJobSpec:
    """插件调度任务声明。

    成熟（tick 触发）时通过 ``TaskQueue.enqueue`` 投递到 ``queue='default'`` worker，
    幂等键格式: ``sched:<plugin_id>:<job_id>:<tick_ts>``。
    """
    plugin_id: str
    job_id: str
    schedule: SchedulerSchedule
    task_type: str
    payload: Mapping
    single_instance: bool = True

    def __post_init__(self):
        """校验任务声明的必填字段与类型。"""
        if not isinstance(self.plugin_id, str) or not self.plugin_id.strip():
            raise ValueError("SchedulerJobSpec.plugin_id 必填")
        if not isinstance(self.job_id, str) or not self.job_id.strip():
            raise ValueError("SchedulerJobSpec.job_id 必填")
        if not isinstance(self.schedule, (IntervalSchedule, CronSchedule)):
            raise ValueError("SchedulerJobSpec.schedule 必须是 IntervalSchedule 或 CronSchedule")
        if not isinstance(self.task_type, str) or not self.task_type.strip():
            raise ValueError("SchedulerJobSpec.task_type 必填")
        if not isinstance(self.payload, Mapping):
            raise ValueError("SchedulerJobSpec.payload 必须是 mapping")
        if not isinstance(self.single_instance, bool):
            raise ValueError("SchedulerJobSpec.single_instance 必须是 bool")


class SchedulerPort(Protocol):
    """主系统暴露给插件的通用调度端口。"""

    def register_job(self, spec: SchedulerJobSpec, *, replace: bool = False) -> None:
        """注册插件调度任务。

        默认在同一 ``(plugin_id, job_id)`` 已存在时抛出 ``ValueError``。
        ``replace=True`` 供宿主插件重载路径使用：仅允许替换**同一**
        ``plugin_id`` 的旧定义；跨插件占用同名 job 仍必须拒绝。
        """
        ...

    def unregister_job(self, plugin_id: str, job_id: str) -> None:
        """注销插件调度任务。

        实现必须拒绝跨插件注销（PermissionError）；不存在的 job 静默忽略。
        """
        ...

    def list_jobs(self, plugin_id: str) -> tuple[SchedulerJobSpec, ...]:
        """返回该插件已注册的所有调度任务（不可变快照）。"""
        ...


__all__ = [
    "SchedulerPort",
    "SchedulerJobSpec",
    "IntervalSchedule",
    "CronSchedule",
    "SchedulerSchedule",
]
