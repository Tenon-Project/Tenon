"""重试策略 — 指数退避重试工具。"""
from __future__ import annotations

import random
import time
from dataclasses import dataclass
from typing import Callable

from src.util.logger import Log


@dataclass(frozen=True)
class RetryPolicy:
    """指数退避重试策略参数配置。"""

    max_attempts: int = 3
    base_delay_ms: int = 500
    max_delay_ms: int = 30000
    backoff_factor: float = 2.0
    jitter: bool = True

    def delay_for_attempt(self, attempt: int) -> float:
        """计算指定重试序号的等待时间（秒）。

        Args:
            attempt: 从 0 开始的重试次数索引。

        Returns:
            等待时长（秒）。
        """
        delay = self.base_delay_ms * (self.backoff_factor ** attempt)
        delay = min(delay, self.max_delay_ms)
        if self.jitter:
            delay = delay * (0.5 + random.random() * 0.5)
        return delay / 1000.0


DEFAULT_POLICY = RetryPolicy()
FAST_POLICY = RetryPolicy(max_attempts=2, base_delay_ms=100, max_delay_ms=2000)
AGGRESSIVE_POLICY = RetryPolicy(max_attempts=5, base_delay_ms=1000, max_delay_ms=60000)


def retry_policy_snapshot() -> dict:
    """返回内置重试策略配置，供管理页面只读展示。

    Returns:
        策略名称到序列化参数的映射字典。
    """
    def serialize(policy: RetryPolicy) -> dict:
        """将 ``RetryPolicy`` 数据类序列化为普通字典。

        Args:
            policy: 待序列化的重试策略实例。

        Returns:
            包含策略字段的字典。
        """
        return {
            "max_attempts": policy.max_attempts,
            "base_delay_ms": policy.base_delay_ms,
            "max_delay_ms": policy.max_delay_ms,
            "backoff_factor": policy.backoff_factor,
            "jitter": policy.jitter,
        }

    return {
        "default": serialize(DEFAULT_POLICY),
        "fast": serialize(FAST_POLICY),
        "aggressive": serialize(AGGRESSIVE_POLICY),
    }


class RetryExhausted(Exception):
    """操作的所有重试次数均已耗尽时抛出的异常。"""

    def __init__(self, last_error: Exception, attempts: int):
        """使用最后一次失败异常与总尝试次数初始化异常。

        Args:
            last_error: 被重试函数最后一次抛出的异常。
            attempts: 实际执行的尝试总次数。
        """
        self.last_error = last_error
        self.attempts = attempts
        super().__init__(f"Retry exhausted after {attempts} attempts: {last_error}")


def with_retry(
    func: Callable,
    *,
    policy: RetryPolicy | None = None,
    on_retry: Callable[[int, Exception], None] | None = None,
    is_retryable: Callable[[Exception], bool] | None = None,
    retry_delay_for_error: Callable[[Exception], float | None] | None = None,
):
    """使用指数退避策略执行 ``func``。

    Args:
        func: 要执行的无参可调用对象。
        policy: 重试策略配置；默认使用 ``DEFAULT_POLICY``。
        on_retry: 每次重试前的可选回调 ``on_retry(attempt, error)``。
        is_retryable: 判断异常是否可重试的可选谓词；默认全部可重试。
        retry_delay_for_error: 为特定异常返回自定义等待秒数的可选函数。

    Returns:
        ``func`` 执行成功时的返回值。

    Raises:
        Exception: 遇到不可重试异常时立即原样抛出。
        RetryExhausted: 所有重试均以可重试异常失败时抛出。
    """
    p = policy or DEFAULT_POLICY
    last_error: Exception | None = None

    for attempt in range(p.max_attempts):
        try:
            return func()
        except Exception as e:
            last_error = e
            if is_retryable and not is_retryable(e):
                raise
            if attempt < p.max_attempts - 1:
                delay_override = (
                    retry_delay_for_error(e)
                    if retry_delay_for_error is not None
                    else None
                )
                delay = (
                    max(0.0, float(delay_override))
                    if delay_override is not None
                    else p.delay_for_attempt(attempt)
                )
                if on_retry:
                    on_retry(attempt + 1, e)
                Log.debug(f"Retry attempt {attempt + 1}/{p.max_attempts} after {delay:.2f}s: {e}")
                time.sleep(delay)

    raise RetryExhausted(last_error, p.max_attempts)
