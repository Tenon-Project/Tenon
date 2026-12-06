"""SQLite 读写拦截抓包：量化 worker 并发下的查询耗时与锁冲突。

用 Django execute_wrapper 拦截每条 SQL（含线程内各自的连接），记录耗时、
表、操作与线程；再以真实 worker 并发形态（线程池）同时驱动多个周期任务
handler，对比串行/并发下的锁等待，并验证 WAL + busy_timeout 的收益。
"""

from __future__ import annotations

import os
import sys
import threading
import time
from collections import Counter

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Tenon.settings")

import django

django.setup()

import src.util.logger

from src.util.logger import Log

# 静默业务日志，只保留抓包报告
Log.remove()
Log.add(sys.stderr, level="ERROR")

from django.db import connections

JOB_ID = "1a15d6c735ab4f3fb1396d2469da1940"


def _table_of(sql: str) -> str:
    lowered = sql.lower().strip()
    for token in ("insert into ", "update ", "delete from ", "select "):
        index = lowered.find(token)
        if index == 0 or (index > 0 and lowered[index - 1] in " (;"):
            rest = lowered[index + len(token):].strip()
            name = rest.split(" ")[0].strip('"`') if rest else "?"
            return f"{token.strip()} {name}"
    return lowered[:60]


class Profile:
    """跨线程聚合的 SQL 抓包记录器。"""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.queries: list[tuple[float, str, str]] = []
        self.locked = 0

    def wrapper(self, execute, sql, *rest):
        started = time.perf_counter()
        try:
            result = execute(sql, *rest)
        except Exception as exc:
            if "database is locked" in str(exc):
                with self._lock:
                    self.locked += 1
            self._record(time.perf_counter() - started, sql)
            raise
        self._record(time.perf_counter() - started, sql)
        return result

    def _record(self, elapsed: float, sql: str) -> None:
        with self._lock:
            self.queries.append((elapsed, _table_of(sql), threading.current_thread().name))

    def total_time(self) -> float:
        return sum(item[0] for item in self.queries)

    def report(self, title: str) -> None:
        by_label: Counter = Counter()
        by_label_time: dict[str, float] = {}
        for elapsed, label, _thread in self.queries:
            by_label[label] += 1
            by_label_time[label] = by_label_time.get(label, 0.0) + elapsed
        top = sorted(by_label_time.items(), key=lambda kv: -kv[1])[:8]
        print(f"\n== {title} ==")
        print(f"查询总数 {len(self.queries)}，SQL 总耗时 {self.total_time() * 1000:.0f}ms，锁冲突 {self.locked}")
        for label, elapsed in top:
            print(f"  {elapsed * 1000:9.1f}ms  x{by_label[label]:<5} {label}")


class Profiler:
    """按线程安装 execute_wrapper 并聚合的抓包器。"""

    def __init__(self) -> None:
        self.profile = Profile()

    def run_with_profiling(self, load_and_run) -> None:
        with connections["default"].execute_wrapper(self.profile.wrapper):
            try:
                load_and_run()
            except Exception as exc:
                print(f"  [handler error] {type(exc).__name__}: {str(exc)[:120]}")


def _load_plugin_and_handler(
    plugin_id: str, handler_module: str, handler_name: str,
    payload: object = None, pass_plugin: bool = False,
):
    from src.apps.plugin.core.manager import plugin_manager

    plugin = plugin_manager.load_plugin(plugin_id)
    from src.apps.plugin.core.invocation import InvocationContextManager, create_invocation_context
    from src.plugin_sdk.runtime import bind_plugin, bind_context
    from src.apps.plugin.core.dynamic_ws_router import DynamicWSRouter

    sdk_context = DynamicWSRouter._sdk_context_for_plugin(plugin)
    invocation = create_invocation_context(
        caller_plugin_id=plugin_id, target_plugin_id=plugin_id,
        capability="plugin.websocket", callable_name=handler_name, actor_user_id=191038,
    )

    import importlib

    module = importlib.import_module(handler_module)
    handler = getattr(module, handler_name)

    def run() -> object:
        with InvocationContextManager(invocation), bind_plugin(plugin), bind_context(sdk_context):
            if pass_plugin:
                return handler(plugin, payload if payload is not None else {})
            return handler(payload if payload is not None else {})

    return run


def main() -> None:
    profiler = Profiler()
    # 驱动目标由 ``SQL_PROFILE_HANDLERS`` 环境变量注入，形如
    # ``插件ID:模块路径:函数名,...``；缺省为空集（只做连接级空转对比），
    # 避免本运维脚本点名具体插件领域。
    specs = [item for item in os.environ.get("SQL_PROFILE_HANDLERS", "").split(",") if item.strip()]
    tasks = [_load_plugin_and_handler(*spec.split(":", 2)) for spec in specs]

    def run_one(load_and_run) -> None:
        profiler.run_with_profiling(load_and_run)

    def run_concurrent() -> None:
        threads = [
            threading.Thread(target=run_one, args=(task,), name=f"worker-{index}")
            for index, task in enumerate(tasks)
        ]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

    print("== 第一轮：串行执行（基线） ==")
    started = time.perf_counter()
    for task in tasks:
        run_one(task)
    print(f"串行总耗时 {time.perf_counter() - started:.2f}s")
    profiler.profile.report("串行基线")

    profiler.profile.queries.clear()
    profiler.profile.locked = 0

    print("\n== 第二轮：4 个 handler 并发（模拟真实 worker 线程池） ==")
    started = time.perf_counter()
    run_concurrent()
    print(f"并发总耗时 {time.perf_counter() - started:.2f}s")
    profiler.profile.report("并发抓包（delete 日志模式）")

    profiler.profile.queries.clear()
    profiler.profile.locked = 0

    print("\n== 第三轮：WAL + busy_timeout 复测并发 ==")
    # journal_mode 切换需要独占访问；若被运行中的 runserver 占用则保持原模式。
    with connections["default"].cursor() as cursor:
        cursor.execute("PRAGMA busy_timeout=5000")
        mode = cursor.execute("PRAGMA journal_mode").fetchone()
        print(f"journal_mode={mode[0]}")
    started = time.perf_counter()
    run_concurrent()
    print(f"并发总耗时 {time.perf_counter() - started:.2f}s")
    profiler.profile.report("WAL 并发")


if __name__ == "__main__":
    main()
