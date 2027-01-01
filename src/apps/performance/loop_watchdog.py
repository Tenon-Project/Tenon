"""ASGI 主循环阻塞诊断。"""
from __future__ import annotations

import asyncio
import contextvars
import os
import sys
import threading
import time

from src.util.logger import Log


def thread_locations(loop_thread: int) -> list[str]:
    """只采集线程栈位置，优先保留事件循环所在的线程。"""
    frames = sys._current_frames()
    locations = []
    for ident in sorted(frames, key=lambda value: value != loop_thread)[:64]:
        frame = frames[ident]
        stack = []
        while frame is not None and len(stack) < 12:
            code = frame.f_code
            stack.append(f"{os.path.basename(code.co_filename)}:{frame.f_lineno}:{code.co_name}")
            frame = frame.f_back
        locations.append(f"{ident} " + " <- ".join(stack))
    return locations


class LoopWatchdog:
    """由独立线程检查事件循环的心跳间隔。"""

    def __init__(self) -> None:
        """初始化事件循环引用与心跳时间戳。"""
        self.loop: asyncio.AbstractEventLoop | None = None
        self.thread_id = 0
        self.last_tick = 0.0
        self.next_report = 0.0

    def observe(self) -> None:
        """在事件循环线程内登记当前循环并启动心跳。"""
        loop = asyncio.get_running_loop()
        if loop is not self.loop:
            self.thread_id = threading.get_ident()
            self.loop = loop
            self._tick(loop)

    def _tick(self, loop: asyncio.AbstractEventLoop) -> None:
        """记录心跳时间、检测事件循环滞后并预约下一次心跳回调。"""
        if self.loop is loop:
            now = time.monotonic()
            prev = self.last_tick
            self.last_tick = now
            if prev:
                lag_ms = max(0.0, (now - prev - 0.2) * 1000.0)
                try:
                    from src.apps.performance.diagnostics import get_diagnostics_engine

                    engine = get_diagnostics_engine()
                    if engine.enabled and lag_ms >= engine.config.loop_lag_warn_ms:
                        engine.record_loop_lag(lag_ms, pid=os.getpid(), thread_id=self.thread_id)
                except Exception:
                    pass
            loop.call_later(0.2, self._tick, loop, context=contextvars.Context())

    def check(self, now: float) -> None:
        """检查心跳是否停顿，超阈值时输出各线程栈位置（限频 60 秒）。"""
        loop = self.loop
        delay = now - self.last_tick
        if not self.last_tick or not loop or not loop.is_running() or delay < 0.4:
            return
        lag_ms = max(0.0, (delay - 0.2) * 1000.0)
        try:
            from src.apps.performance.diagnostics import get_diagnostics_engine

            engine = get_diagnostics_engine()
            if engine.enabled and lag_ms >= engine.config.loop_lag_warn_ms:
                engine.record_loop_lag(lag_ms, pid=os.getpid(), thread_id=self.thread_id)
        except Exception:
            pass
        if delay < 2.2 or now < self.next_report:
            return
        self.next_report = now + 60
        Log.warning("[ASGI] 事件循环停顿 {:.2f}s pid={} loop_thread={}\n{}",
                    delay - 0.2, os.getpid(), self.thread_id, "\n".join(thread_locations(self.thread_id)))

    def run(self) -> None:
        """看门狗主循环：每 0.5 秒检查一次事件循环心跳。"""
        while True:
            time.sleep(0.5)
            self.check(time.monotonic())


watchdog = LoopWatchdog()
