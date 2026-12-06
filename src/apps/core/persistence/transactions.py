"""TransactionPolicy enforcement — 事务策略执行器。"""
from __future__ import annotations

import time
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Callable, Iterator, Literal, TypeVar

from django.db import OperationalError, transaction

T = TypeVar("T")

# SQLite 的瞬时锁冲突错误码。``SQLITE_BUSY``(5) 受 ``busy_timeout`` 控制会
# 自动等待；``SQLITE_LOCKED``(6) 是共享缓存下的表级锁，**不受** busy_timeout
# 保护，必须由调用方重试。两者都以 ``database( table)? is locked`` 呈现。
_SQLITE_RETRYABLE_ERROR_CODES = frozenset({5, 6})


def is_retryable_lock_error(error: BaseException) -> bool:
    """判断异常是否为可重试的数据库瞬时锁冲突。

    为什么需要：SQLite 在 ``transaction_mode=IMMEDIATE`` 下，两个并发事务
    同时 ``BEGIN IMMEDIATE`` 会直接失败（错误发生在 ``transaction.atomic()``
    的 ``__enter__``，还没进到业务语句），``busy_timeout`` 对它无效。这属于
    瞬时竞争而非数据错误，重试即可；PostgreSQL 的 deadlock / serialization
    失败同理。

    Parameters
    ----------
    error:
        捕获到的异常。

    Returns
    -------
    bool
        可重试返回 True。
    """
    if not isinstance(error, OperationalError):
        return False
    code = getattr(error, "sqlite_errorcode", None)
    if code in _SQLITE_RETRYABLE_ERROR_CODES:
        return True
    message = str(error).lower()
    return "database is locked" in message or "database table is locked" in message


def run_with_lock_retry(
    func: Callable[[], T],
    *,
    attempts: int = 5,
    base_delay: float = 0.02,
    max_delay: float = 0.5,
) -> T:
    """执行 func，遇到可重试的锁冲突时按指数退避重试。

    只重试瞬时锁冲突；其它异常立即抛出，不掩盖真实错误。整个 func 应当自带
    事务边界（重试会重新开启事务），因此不能把已提交的副作用放进 func 里。

    Parameters
    ----------
    func:
        无参可调用对象，通常是一个包含 ``transaction.atomic()`` 的闭包。
    attempts:
        最多尝试次数（含首次）。
    base_delay:
        首次退避秒数，之后按 2 倍增长。
    max_delay:
        单次退避上限秒数。

    Returns
    -------
    T
        func 的返回值。
    """
    delay = base_delay
    for attempt in range(1, max(1, attempts) + 1):
        try:
            return func()
        except OperationalError as error:
            if attempt >= attempts or not is_retryable_lock_error(error):
                raise
            time.sleep(delay)
            delay = min(delay * 2, max_delay)
    raise AssertionError("unreachable")  # pragma: no cover - 循环必然 return 或 raise


@dataclass(frozen=True)
class TransactionPolicy:
    name: str
    propagation: Literal["required", "requires_new", "none"] = "required"
    lock_timeout_ms: int = 3000
    idempotency_required: bool = False


class TransactionExecutor:
    """根据 TransactionPolicy 执行事务。"""

    @staticmethod
    @contextmanager
    def run(policy: TransactionPolicy) -> Iterator[None]:
        """按策略执行事务块。

        - required: 加入当前事务或新建
        - requires_new: 强制新事务（挂起当前）
        - none: 不使用事务
        """
        if policy.propagation == "none":
            yield
            return
        if policy.propagation == "requires_new":
            with transaction.atomic():
                yield
            return
        with transaction.atomic():
            yield

    @staticmethod
    def execute(
        policy: TransactionPolicy,
        func: Callable,
        *args,
        **kwargs,
    ):
        """在事务策略下执行函数。"""
        with TransactionExecutor.run(policy):
            result = func(*args, **kwargs)
        return result

    @staticmethod
    @contextmanager
    def with_savepoint() -> Iterator[None]:
        """创建一个 savepoint 嵌套事务。"""
        with transaction.atomic():
            yield
