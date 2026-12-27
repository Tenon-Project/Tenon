"""幂等记录的最小契约实现（预留/完成的内存语义，供持久化层实现复用接口）。"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Literal


@dataclass(frozen=True)
class IdempotencyRecord:
    """幂等键记录：预留、完成或失败三态及可选结果。"""

    key: str
    status: Literal["reserved", "completed", "failed"]
    result: object | None = None


class IdempotencyService:
    """幂等服务的内存实现：预留键并返回完成记录。"""

    def reserve(self, key: str) -> IdempotencyRecord:
        """预留幂等键，返回 reserved 状态记录。

        Args:
            key: 幂等键。

        Returns:
            status 为 reserved 的记录。
        """
        return IdempotencyRecord(key=key, status="reserved")

    def finish(self, key: str, result: object | None = None) -> IdempotencyRecord:
        """标记幂等键完成并附带结果。

        Args:
            key: 幂等键。
            result: 首次执行的结果（可选）。

        Returns:
            status 为 completed 的记录。
        """
        return IdempotencyRecord(key=key, status="completed", result=result)

