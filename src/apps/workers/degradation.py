"""Worker 降级策略 — 队列满时返回 503，依赖不可用时执行降级。"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable

from src.util.logger import Log

from src.apps.workers.task_queue import TaskQueue


@dataclass(frozen=True)
class DegradationPolicy:
    """控制队列压力阈值与依赖检查周期的降级策略配置。"""

    queue_full_threshold: int = 10000
    dependency_check_interval: int = 30


class CircuitState:
    """表示断路器状态的字符串常量。"""

    CLOSED = "closed"
    OPEN = "open"
    HALF_OPEN = "half_open"


class CircuitBreaker:
    """用于 Worker 依赖降级的简易断路器。"""

    def __init__(self, name: str, failure_threshold: int = 5, recovery_timeout: int = 30):
        """初始化断路器实例。

        Args:
            name: 受保护依赖的唯一标识。
            failure_threshold: 触发断路器打开所需的连续失败次数。
            recovery_timeout: OPEN 状态下发起恢复探测前的等待秒数。
        """
        self.name = name
        self.failure_threshold = failure_threshold
        self.recovery_timeout = recovery_timeout
        self._state = CircuitState.CLOSED
        self._failure_count = 0
        self._last_failure_ts: float = 0

    @property
    def state(self) -> str:
        """返回当前断路器状态；超时后自动从 OPEN 转为 HALF_OPEN。

        Returns:
            ``CircuitState`` 中定义的当前状态字符串。
        """
        if self._state == CircuitState.OPEN:
            import time
            if time.time() - self._last_failure_ts > self.recovery_timeout:
                self._state = CircuitState.HALF_OPEN
        return self._state

    def record_success(self) -> None:
        """在调用成功后重置失败计数并关闭断路器。"""
        self._failure_count = 0
        self._state = CircuitState.CLOSED

    def record_failure(self) -> None:
        """记录依赖失败，达到阈值时打开断路器。"""
        import time
        if self.state == CircuitState.OPEN:
            return
        self._failure_count += 1
        self._last_failure_ts = time.time()
        if self._failure_count >= self.failure_threshold:
            self._state = CircuitState.OPEN
            Log.warning(f"CircuitBreaker[{self.name}] opened after {self._failure_count} failures")

    def is_available(self) -> bool:
        """返回当前是否允许经此断路器发起调用。

        Returns:
            处于 CLOSED 或 HALF_OPEN 时返回 ``True``，OPEN 时返回 ``False``。
        """
        return self.state != CircuitState.OPEN

    def retry_after_seconds(self) -> int:
        """返回距下次恢复探测的剩余等待秒数，可执行时返回 0。

        OPEN 状态下将剩余等待时间向上取整并至少返回 1 秒，以便被熔断拒绝的
        任务按真实恢复窗口延后重派，而非原地重试耗尽后落入死信队列。

        Returns:
            OPEN 状态返回正整数等待秒数，其余状态返回 ``0``。
        """
        if self.state != CircuitState.OPEN:
            return 0
        import time
        remaining = self.recovery_timeout - (time.time() - self._last_failure_ts)
        return max(1, int(remaining) + 1)

    def snapshot(self) -> dict:
        """返回断路器状态的只读字典快照。

        Returns:
            包含断路器名称、状态、可用性与计数信息的字典。
        """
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
    """获取 ``name`` 对应的缓存断路器，不存在时按参数创建。

    Args:
        name: 断路器唯一名称。
        **kwargs: 首次创建时透传给构造函数的可选参数。

    Returns:
        注册在 ``name`` 下的 ``CircuitBreaker`` 实例。
    """
    if name not in _breakers:
        _breakers[name] = CircuitBreaker(name, **kwargs)
    return _breakers[name]


def degradation_snapshot(policy: DegradationPolicy | None = None) -> dict:
    """返回降级策略配置与已知断路器状态，供管理页面只读展示。

    Args:
        policy: 可选策略覆盖；默认使用 ``DegradationPolicy()``。

    Returns:
        包含策略参数与按名称排序的断路器快照字典。
    """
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
    """检查队列压力与依赖可用性的降级管理器。"""

    def __init__(self, policy: DegradationPolicy | None = None):
        """使用可选降级策略初始化降级管理器。

        Args:
            policy: 降级阈值配置；默认使用 ``DegradationPolicy()``。
        """
        self.policy = policy or DegradationPolicy()

    def check_queue_pressure(self, queue: str) -> bool:
        """检查队列长度是否达到或超过满载阈值。

        Args:
            queue: 要检查的队列名称。

        Returns:
            应拒绝新请求时返回 ``True``，否则返回 ``False``。
        """
        length = TaskQueue.queue_length(queue)
        if length >= self.policy.queue_full_threshold:
            Log.warning(f"Degradation: queue '{queue}' length {length} >= threshold {self.policy.queue_full_threshold}")
            return True
        return False

    def check_dependency(self, name: str) -> bool:
        """检查指定依赖的断路器是否允许执行。

        Args:
            name: 依赖断路器名称。

        Returns:
            依赖可用时返回 ``True``，否则返回 ``False``。
        """
        breaker = get_circuit_breaker(name)
        return breaker.is_available()

    def execute_with_fallback(
        self,
        primary: Callable,
        fallback: Callable,
        *,
        dependency: str | None = None,
    ):
        """执行 ``primary``，在依赖不可用或调用异常时回退到 ``fallback``。

        Args:
            primary: 优先执行的主函数。
            fallback: 降级或抛出异常时调用的兜底函数。
            dependency: 可选的用于保护 ``primary`` 的断路器名称。

        Returns:
            ``primary`` 或 ``fallback`` 的返回值。
        """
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
