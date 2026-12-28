"""实时连接的有界同步调用。"""
from collections.abc import Awaitable, Callable
from concurrent.futures import Future, ThreadPoolExecutor
from threading import BoundedSemaphore
from typing import ParamSpec, TypeVar

from channels.db import database_sync_to_async

P = ParamSpec("P")
T = TypeVar("T")


class RealtimeBusy(RuntimeError):
    """实时鉴权线程与等待队列均已占满。"""


class RealtimeExecutor(ThreadPoolExecutor):
    """满载时立即拒绝，底层任务真正结束后才归还容量。"""

    def __init__(self, workers: int, pending: int, name: str) -> None:
        """初始化有界执行器：``workers`` 个工作线程加 ``pending`` 个等待名额。"""
        super().__init__(max_workers=workers, thread_name_prefix=name)
        self.slots = BoundedSemaphore(workers + pending)

    def submit(self, fn: Callable[P, T], /, *args: P.args, **kwargs: P.kwargs) -> Future[T]:
        """提交任务；无剩余容量时立即抛出 ``RealtimeBusy``。"""
        if not self.slots.acquire(blocking=False):
            raise RealtimeBusy("实时连接繁忙")
        try:
            future = super().submit(fn, *args, **kwargs)
        except BaseException:
            self.slots.release()
            raise
        future.add_done_callback(lambda _: self.slots.release())
        return future


_ws_pool = RealtimeExecutor(4, 32, "ws-auth")
_sse_pool = RealtimeExecutor(2, 16, "sse-auth")


def ws_lookup(fn: Callable[P, T]) -> Callable[P, Awaitable[T]]:
    """在 WebSocket 鉴权线程池中运行同步查询。"""
    return database_sync_to_async(fn, thread_sensitive=False, executor=_ws_pool)


def sse_lookup(fn: Callable[P, T]) -> Callable[P, Awaitable[T]]:
    """在 SSE 鉴权线程池中运行同步查询。"""
    return database_sync_to_async(fn, thread_sensitive=False, executor=_sse_pool)
