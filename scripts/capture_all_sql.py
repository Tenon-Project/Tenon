"""全路径 SQL 抓包：通过类级 monkey-patch ``CursorWrapper`` 覆盖所有线程与连接。

在单个 Django 进程内拦截全部 SQL（ORM / 原生 / 插件数据网关），驱动周期
任务与真实 API 请求持续采集，结果写入 JSONL 供逐条分析。
"""

from __future__ import annotations

import json
import os
import sys
import threading
import time
from datetime import datetime, timezone

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "Tenon.settings")

import django

django.setup()

import src.util.logger  # noqa: F401,E402

from src.util.logger import Log  # noqa: E402

Log.remove()
Log.add(sys.stderr, level="CRITICAL")

CAPTURE_PATH = os.environ.get("SQL_CAPTURE_PATH", "/tmp/sql_capture.jsonl")
CAPTURE_SECONDS = float(os.environ.get("SQL_CAPTURE_SECONDS", "30"))


class SqlCapture:
    """线程安全的 JSONL SQL 抓包记录器。"""

    def __init__(self, path: str) -> None:
        """打开待写入的抓包输出文件。

        Args:
            path: 目标 JSONL 文件路径。
        """
        self._path = path
        self._lock = threading.Lock()
        self._file = open(path, "w", encoding="utf-8")
        self.count = 0

    def record(self, sql: str, elapsed_ms: float, error: str = "") -> None:
        """向 JSONL 日志追加一条捕获的 SQL 执行记录。

        Args:
            sql: SQL 语句文本（截断至 600 字符）。
            elapsed_ms: 查询执行耗时（毫秒）。
            error: 执行失败时的格式化异常信息。
        """
        with self._lock:
            self.count += 1
            self._file.write(json.dumps({
                "sql": sql[:600],
                "ms": round(elapsed_ms, 3),
                "thread": threading.current_thread().name,
                "error": error,
                "ts": datetime.now(timezone.utc).isoformat(),
            }, ensure_ascii=False) + "\n")

    def close(self) -> None:
        """关闭底层 JSONL 输出文件。"""
        self._file.close()


_capture: SqlCapture | None = None
_original_execute = None
_original_executemany = None


def _captured_execute(cursor_self, sql, params=None):
    """包装 ``CursorWrapper.execute`` 以记录 SQL 耗时与错误。

    Args:
        cursor_self: Django ``CursorWrapper`` 实例。
        sql: SQL 语句字符串。
        params: 可选的查询参数序列或字典。

    Returns:
        原始 ``execute`` 调用的返回值。

    Raises:
        Exception: 记录错误信息后原样重新抛出数据库异常。
    """
    started = time.perf_counter()
    error = ""
    try:
        return _original_execute(cursor_self, sql, params)
    except Exception as exc:
        error = f"{type(exc).__name__}: {str(exc)[:150]}"
        raise
    finally:
        elapsed_ms = (time.perf_counter() - started) * 1000
        if _capture is not None:
            _capture.record(sql, elapsed_ms, error)


def _captured_executemany(cursor_self, sql, params_list):
    """包装 ``CursorWrapper.executemany`` 以记录批量 SQL 耗时与错误。

    Args:
        cursor_self: Django ``CursorWrapper`` 实例。
        sql: SQL 语句字符串。
        params_list: 参数序列或字典的可迭代对象。

    Returns:
        原始 ``executemany`` 调用的返回值。

    Raises:
        Exception: 记录错误信息后原样重新抛出数据库异常。
    """
    started = time.perf_counter()
    error = ""
    try:
        return _original_executemany(cursor_self, sql, params_list)
    except Exception as exc:
        error = f"{type(exc).__name__}: {str(exc)[:150]}"
        raise
    finally:
        elapsed_ms = (time.perf_counter() - started) * 1000
        if _capture is not None:
            _capture.record(sql, elapsed_ms, error)


def _start_capture() -> None:
    """安装类级 ``CursorWrapper`` 钩子并打开 JSONL 记录器。"""
    global _capture, _original_execute, _original_executemany
    _capture = SqlCapture(CAPTURE_PATH)
    from django.db.backends.utils import CursorWrapper

    _original_execute = CursorWrapper.execute
    _original_executemany = CursorWrapper.executemany
    CursorWrapper.execute = _captured_execute
    CursorWrapper.executemany = _captured_executemany


def _stop_capture() -> None:
    """恢复原始 ``CursorWrapper`` 方法并关闭 JSONL 记录器。"""
    global _capture
    from django.db.backends.utils import CursorWrapper

    CursorWrapper.execute = _original_execute
    CursorWrapper.executemany = _original_executemany
    if _capture is not None:
        _capture.close()
        _capture = None


def _login_token() -> str:
    """为验收管理员账号签发 access token。

    Returns:
        已签名的 JWT access token 字符串。
    """
    from src.apps.user_manager.models import User
    from src.util.jwtUtils import generate_access_token

    user = User.objects.get(userName="agent_accept_admin")
    return generate_access_token(int(user.id), str(user.userName))


def _periodic_task_worker(stop_event: threading.Event) -> None:
    """驱动由 ``SQL_CAPTURE_HANDLERS`` 配置的周期插件任务处理器。

    目标规格以逗号分隔，格式为 ``plugin_id:module_path:func_name``。未设置时
    不调用任何插件处理器（仅做 API 抓包），保持运维脚本与具体插件领域解耦。

    Args:
        stop_event: 通知工作线程退出的共享停止事件。
    """
    from src.apps.plugin.core.dynamic_ws_router import DynamicWSRouter
    from src.apps.plugin.core.invocation import InvocationContextManager, create_invocation_context
    from src.apps.plugin.core.manager import plugin_manager
    from src.plugin_sdk.runtime import bind_context, bind_plugin

    jobs: list = []
    for spec in [item for item in os.environ.get("SQL_CAPTURE_HANDLERS", "").split(",") if item.strip()]:
        plugin_id, module, func = spec.split(":", 2)
        try:
            plugin = plugin_manager.load_plugin(plugin_id)
            sdk_ctx = DynamicWSRouter._sdk_context_for_plugin(plugin)
            inv = create_invocation_context(
                caller_plugin_id=plugin_id, target_plugin_id=plugin_id,
                capability="plugin.websocket", callable_name=func, actor_user_id=191038,
            )
            import importlib

            handler = getattr(importlib.import_module(module), func)
            jobs.append((plugin, sdk_ctx, inv, handler))
        except Exception:
            pass

    while not stop_event.is_set():
        for plugin, sdk_ctx, inv, handler in jobs:
            if stop_event.is_set():
                return
            try:
                with InvocationContextManager(inv), bind_plugin(plugin), bind_context(sdk_ctx):
                    handler({})
            except Exception:
                pass
        stop_event.wait(2.0)


def _api_request_worker(stop_event: threading.Event, token: str) -> None:
    """经完整 Django 中间件栈驱动真实 REST API 请求。

    Args:
        stop_event: 通知工作线程退出的共享停止事件。
        token: 随每个请求附带的 Bearer access token。
    """
    from django.test import Client

    client = Client()
    auth = {"HTTP_AUTHORIZATION": f"Bearer {token}"}
    paths = [
        "/api/agent/sessions?pageSize=20",
        "/api/agent/sessions",
        "/api/agent/models",
        "/api/audit/list?page=1&pageSize=20",
        "/api/setting/public",
    ]
    index = 0
    while not stop_event.is_set():
        path = paths[index % len(paths)]
        index += 1
        try:
            client.get(path, **auth)
        except Exception:
            pass
        stop_event.wait(0.5)


def main() -> None:
    """在后台周期任务与 API 驱动线程上执行 SQL 抓包。"""
    stop_event = threading.Event()
    _start_capture()

    token = _login_token()
    threads = [
        threading.Thread(target=_periodic_task_worker, args=(stop_event,), name="periodic-tasks"),
        threading.Thread(target=_api_request_worker, args=(stop_event, token), name="api-requests"),
    ]
    for thread in threads:
        thread.start()

    print(f"抓包中（{CAPTURE_SECONDS}s）...", flush=True)
    time.sleep(CAPTURE_SECONDS)
    stop_event.set()
    for thread in threads:
        thread.join(timeout=30)
    _stop_capture()
    print(f"抓包完成：{_capture.count if _capture else 0} 条 SQL → {CAPTURE_PATH}")


if __name__ == "__main__":
    main()
