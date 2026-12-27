"""后台协程执行器 — 为同步调用方提供稳定的事件循环。

宿主里有若干同步路径需要调用只能在协程里执行的客户端（例如 TDengine 的
``aiohttp`` 会话）。直接用 ``asgiref.sync.async_to_sync`` 会把调用挂到 asgiref
的全局线程池上：在插件沙箱线程池内、或在解释器/池正在关闭时，会抛出
``cannot schedule new futures after interpreter shutdown``，导致同步调用方
拿不到确定结果。

本模块用一条常驻后台线程持有独立事件循环，所有调用通过
``run_coroutine_threadsafe`` 提交：

- 不依赖 asgiref 线程池，与沙箱执行线程互不影响；
- 同一个循环复用客户端会话，避免每次调用重建连接；
- 循环在进程退出时由解释器回收，不注册 ``atexit`` 长任务。

调用方只应传入「短时有界」的协程；本模块不做超时取消，超时由调用方
自身的网络超时参数控制。
"""

from __future__ import annotations

import asyncio
import concurrent.futures
import threading
from collections.abc import Coroutine
from typing import Any

from src.util.logger import Log


class _BackgroundLoop:
    """持有独立事件循环的常驻后台线程。"""

    def __init__(self) -> None:
        """初始化后台事件循环、线程引用与启动锁。"""
        self._loop: asyncio.AbstractEventLoop | None = None
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def _ensure_started(self) -> asyncio.AbstractEventLoop:
        """惰性启动后台事件循环；重复调用返回同一实例。

        Returns:
            正在运行的后台 ``asyncio`` 事件循环对象。
        """
        loop = self._loop
        if loop is not None and loop.is_running():
            return loop
        with self._lock:
            loop = self._loop
            if loop is not None and loop.is_running():
                return loop
            loop = asyncio.new_event_loop()
            thread = threading.Thread(
                target=self._run_loop,
                args=(loop,),
                name="tenon-background-loop",
                daemon=True,
            )
            self._loop = loop
            self._thread = thread
            thread.start()
            return loop

    @staticmethod
    def _run_loop(loop: asyncio.AbstractEventLoop) -> None:
        """后台线程主体：持续驱动事件循环直到被停止。

        Args:
            loop: 由当前线程托管的事件循环对象。
        """
        asyncio.set_event_loop(loop)
        try:
            loop.run_forever()
        finally:
            try:
                loop.run_until_complete(loop.shutdown_asyncgens())
            except Exception as exc:  # noqa: BLE001 — 退出阶段只记录
                Log.warning(f"后台事件循环关闭异步生成器失败: {exc}")
            loop.close()

    def run(self, coro: Coroutine[Any, Any, Any], *, timeout: float | None = None) -> Any:
        """向后台事件循环提交协程并阻塞等待结果。

        Args:
            coro: 待执行协程对象。
            timeout: 最大等待秒数；``None`` 表示不限时。

        Returns:
            协程执行完成后的返回值。

        Raises:
            RuntimeError: 当后台事件循环已关闭时抛出。
            TimeoutError: 当超过 ``timeout`` 仍未完成时抛出。
        """
        loop = self._ensure_started()
        try:
            future = asyncio.run_coroutine_threadsafe(coro, loop)
        except RuntimeError:
            # 循环已关闭（进程退出中）：确保协程不被弃置，再向调用方报错。
            coro.close()
            raise
        try:
            return future.result(timeout=timeout)
        except concurrent.futures.TimeoutError as exc:
            future.cancel()
            raise TimeoutError("后台协程执行超时") from exc

    def stop(self) -> None:
        """停止后台循环；仅用于测试与进程收尾。"""
        loop = self._loop
        thread = self._thread
        self._loop = None
        self._thread = None
        if loop is None:
            return
        try:
            loop.call_soon_threadsafe(loop.stop)
        except RuntimeError:
            pass
        if thread is not None and thread.is_alive():
            thread.join(timeout=5)


_BACKGROUND_LOOP = _BackgroundLoop()


def run_in_background_loop(
    coro: Coroutine[Any, Any, Any],
    *,
    timeout: float | None = None,
) -> Any:
    """在常驻后台事件循环中执行协程并返回结果。

    Args:
        coro: 待执行的短时有界协程对象。
        timeout: 最大等待秒数；``None`` 表示不限时。

    Returns:
        协程执行完成后的返回值。
    """
    return _BACKGROUND_LOOP.run(coro, timeout=timeout)


def stop_background_loop() -> None:
    """停止常驻后台事件循环（测试与进程收尾使用）。"""
    _BACKGROUND_LOOP.stop()


__all__ = ["run_in_background_loop", "stop_background_loop"]
