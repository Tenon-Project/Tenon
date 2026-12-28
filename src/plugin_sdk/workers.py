"""Worker 终态失败事实的公共 DTO。"""
from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class WorkerTerminalFailure:
    """宿主在 Worker handler 重试耗尽后交付的有界失败事实。"""

    task_id: str
    task_type: str
    attempts: int
    error_message: str = ""

    def __post_init__(self) -> None:
        """校验任务标识、重试次数与错误信息的类型和长度边界。"""
        if (
            type(self.task_id) is not str
            or not self.task_id
            or len(self.task_id) > 128
            or type(self.task_type) is not str
            or not self.task_type
            or len(self.task_type) > 128
            or type(self.attempts) is not int
            or not 1 <= self.attempts <= 100
            or type(self.error_message) is not str
            or len(self.error_message) > 500
            or any(
                ord(character) < 32 or ord(character) == 127
                for character in self.error_message
            )
        ):
            raise ValueError("Worker terminal failure fields are invalid")


__all__ = ["WorkerTerminalFailure"]
