"""
异步工具函数 — 在同步上下文中运行异步代码
"""
import asyncio
import concurrent.futures
from collections.abc import Awaitable, Callable
from functools import wraps
from typing import ParamSpec, TypeVar

from asgiref.sync import sync_to_async
from channels.db import database_sync_to_async
from django.db import connections

P = ParamSpec("P")
T = TypeVar("T")


def owned_database_sync_to_async(
    func: Callable[P, T], *, thread_sensitive: bool = False,
) -> Callable[P, Awaitable[T]]:
    """在原线程关闭本次 ORM 调用新建的连接，保留调用方已有连接与事务。"""
    @wraps(func)
    def run(*args: P.args, **kwargs: P.kwargs) -> T:
        existing = {
            db.alias: db.connection
            for db in connections.all(initialized_only=True)
            if db.connection is not None
        }
        try:
            return func(*args, **kwargs)
        finally:
            for db in connections.all(initialized_only=True):
                if db.connection is not None and db.connection is not existing.get(db.alias):
                    db.close()

    # thread-sensitive 调用可能回到持有业务事务的同步调用线程；
    # Channels 的 close_old_connections 会关闭非自动提交连接。
    adapter = sync_to_async if thread_sensitive else database_sync_to_async
    return adapter(run, thread_sensitive=thread_sensitive)


def run_async(coro):
    """在同步函数中运行异步协程。

    使用场景：在同步 DRF 视图中调用异步客户端（过渡方案，优先使用异步视图）。

    Args:
        coro: 待执行的异步协程对象。

    Returns:
        协程执行完成后的返回值。
    """
    try:
        loop = asyncio.get_event_loop()
        if loop.is_running():
            with concurrent.futures.ThreadPoolExecutor() as pool:
                return pool.submit(asyncio.run, coro).result()
        elif loop.is_closed():
            return asyncio.run(coro)
        else:
            return loop.run_until_complete(coro)
    except RuntimeError:
        return asyncio.run(coro)
