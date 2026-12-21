"""Worker degradation policy — 队列满返回 503，依赖不可用时降级。"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from src.util.logger import Log

from src.apps.workers.task_queue import TaskQueue


@dataclass(frozen=True)
class DegradationPolicy:
    """降级策略配置。"""
    queue_full_threshold: int = 10000
    dependency_check_interval: int = 30


class CircuitState:
    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class CircuitBreaker:
    """简易断路器，用于依赖降级。"""

    def __init__(self, name: str, failure_threshold: int = 5, recovery_timeout: int = 30):
        self.name = name
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self._state = CircuitState.CLOSED
        self._failure_count = 0
        self._last_failure_ts: float = 0

    @property
    def state(self) -> str:
        if self._state == CircuitState.OPEN:
            import time
            if time.time() - self._last_failure_ts > self.recovery_timeout:
                self._state = CircuitState.HALF_OPEN
        return self._state

    def record_success(self) -> None:
        self._failure_count = 0
        self._state = CircuitState.CLOSED

    def record_failure(self) -> None:
        import time
        if self.state == CircuitState.OPEN:
            return
        self._failure_count += 1
        self._last_failure_ts = time.time()
        if self._failure_count >= self.failure_threshold:
            self._state = CircuitState.OPEN
            Log.warning(f"CircuitBreaker[{self.name}] opened after {self._failure_count} failures")

    def is_available(self) -> bool:
        return self.state != CircuitState.OPEN

    def retry_after_seconds(self) -> int:
        """OPEN 状态距恢复探测的剩余等待秒数（向上取整、至少 1）；可执行时返回 0。

        被熔断拒绝的任务要按这个值退避重派，而不是按默认策略原地重试耗尽后落死信。
        """
        if self.state != CircuitState.OPEN:
            return 0
        import time
        remaining = self.recovery_timeout - (time.time() - self._last_failure_ts)
        return max(1, int(remaining) + 1)

    def snapshot(self) -> dict:
        """返回断路器只读状态。"""
        return {
            "name": self.name,
            "state": self.state,
            "available": self.is_available(),
            "failure_count": self._failure_count,
            "failure_threshold": self.failure_threshold,
            "recovery_timeout": self.recovery_timeout,
            "last_failure_ts": self._last_failure_ts,
        }


_breakers: dict[str, CircuitBreaker] = {}


def get_circuit_breaker(name: str, **kwargs) -> CircuitBreaker:
    if name not in _breakers:
        _breakers[name] = CircuitBreaker(name, **kwargs)
    return _breakers[name]


def degradation_snapshot(policy: DegradationPolicy | None = None) -> dict:
    """返回降级策略和已知断路器状态，供管理页面只读展示。"""
    p = policy or DegradationPolicy()
    return {
        "policy": {
            "queue_full_threshold": p.queue_full_threshold,
            "dependency_check_interval": p.dependency_check_interval,
        },
        "circuit_breakers": [
            breaker.snapshot()
            for breaker in sorted(_breakers.values(), key=lambda item: item.name)
        ],
    }


class DegradationManager:
    """降级管理器 — 检查队列压力和依赖可用性。"""

    def __init__(self, policy: DegradationPolicy | None = None):
        self.policy = policy or DegradationPolicy()

    def check_queue_pressure(self, queue: str) -> bool:
        """队列长度超阈值时返回 True（应拒绝新请求）。"""
        length = TaskQueue.queue_length(queue)
        if length >= self.policy.queue_full_threshold:
            Log.warning(f"Degradation: queue '{queue}' length {length} >= threshold {self.policy.queue_full_threshold}")
            return True
        return False

    def check_dependency(self, name: str) -> bool:
        """检查依赖断路器是否可用。"""
        breaker = get_circuit_breaker(name)
        return breaker.is_available()

    def execute_with_fallback(
        self,
        primary: Callable,
        fallback: Callable,
        *,
        dependency: str | None = None,
    ):
        """带降级的执行：依赖不可用时走 fallback。"""
        if dependency and not self.check_dependency(dependency):
            Log.info(f"Degradation: dependency '{dependency}' unavailable, using fallback")
            return fallback()
        try:
            result = primary()
            if dependency:
                get_circuit_breaker(dependency).record_success()
            return result
        except Exception as e:
            if dependency:
                get_circuit_breaker(dependency).record_failure()
            Log.warning(f"Degradation: primary failed ({e}), using fallback")
            return fallback()
