"""带全量 SQL 抓包的 ``runserver`` 包装器。

节点心跳、遥测与上行 action 的 SQL 只会出现在 Panel 进程里，外部脚本无法
monkey-patch；本脚本先在同进程内对 ``CursorWrapper`` 安装类级抓包补丁，
再以 ``--noreload`` 启动真实 ASGI 服务，将全部节点 WS、HTTP API 与 Channels
SQL 写入 JSONL。

用法（先停止既有 runserver，确保 8000 端口空闲）：

    SQL_CAPTURE_PATH=/tmp/sql_capture_panel.jsonl \\
    SQL_CAPTURE_SECONDS=180 \\
    python3 scripts/capture_runserver.py 0.0.0.0:8000

抓包窗口结束后只关闭文件并摘除补丁，服务继续存活。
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

import src.util.logger  # noqa: F401,E402  确保 Loguru sink 先于插件加载。

from src.util.logger import Log  # noqa: E402

# 控制台仅保留关键错误，避免淹没抓包报告。
Log.remove()
Log.add(sys.stderr, level="ERROR")

CAPTURE_PATH = os.environ.get("SQL_CAPTURE_PATH", "/tmp/sql_capture_panel.jsonl")
CAPTURE_SECONDS = float(os.environ.get("SQL_CAPTURE_SECONDS", "180"))


class _Capture:
    """线程安全的 JSONL SQL 记录器。"""

    def __init__(self, path: str) -> None:
        """打开目标 JSONL 日志文件。

        Args:
            path: 捕获 SQL 记录的输出文件路径。
        """
        self._file = open(path, "w", encoding="utf-8")
        self._lock = threading.Lock()
        self.count = 0

    def record(self, sql: str, elapsed_ms: float, error: str = "") -> None:
        """在锁保护下追加一条 SQL 记录。

        Args:
            sql: SQL 语句文本（截断至 600 字符）。
            elapsed_ms: 查询耗时（毫秒）。
            error: 可选的格式化异常说明。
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
        """安全刷盘并关闭 JSONL 输出文件。"""
        with self._lock:
            self._file.flush()
            self._file.close()


_capture: _Capture | None = None
_original_execute = None
_original_executemany = None


def _captured_execute(cursor_self, sql, params=None):
    """包装 ``CursorWrapper.execute`` 以统计 SQL 耗时与错误。

    Args:
        cursor_self: Django ``CursorWrapper`` 实例。
        sql: SQL 语句文本。
        params: 可选的查询参数序列或字典。

    Returns:
        原始 ``execute`` 调用的返回值。

    Raises:
        Exception: 记录后原样重新抛出数据库异常。
    """
    started = time.perf_counter()
    error = ""
    try:
        return _original_execute(cursor_self, sql, params)
    except Exception as exc:
        error = f"{type(exc).__name__}: {str(exc)[:150]}"
        raise
    finally:
        if _capture is not None:
            _capture.record(sql, (time.perf_counter() - started) * 1000, error)


def _captured_executemany(cursor_self, sql, params_list):
    """包装 ``CursorWrapper.executemany`` 以统计批量 SQL 耗时与错误。

    Args:
        cursor_self: Django ``CursorWrapper`` 实例。
        sql: SQL 语句文本。
        params_list: 参数序列或字典的可迭代对象。

    Returns:
        原始 ``executemany`` 调用的返回值。

    Raises:
        Exception: 记录后原样重新抛出数据库异常。
    """
    started = time.perf_counter()
    error = ""
    try:
        return _original_executemany(cursor_self, sql, params_list)
    except Exception as exc:
        error = f"{type(exc).__name__}: {str(exc)[:150]}"
        raise
    finally:
        if _capture is not None:
            _capture.record(sql, (time.perf_counter() - started) * 1000, error)


def install_capture() -> None:
    """对 ``CursorWrapper`` 安装类级补丁以覆盖全部线程与连接。"""
    global _capture, _original_execute, _original_executemany
    from django.db.backends.utils import CursorWrapper

    _capture = _Capture(CAPTURE_PATH)
    _original_execute = CursorWrapper.execute
    _original_executemany = CursorWrapper.executemany
    CursorWrapper.execute = _captured_execute
    CursorWrapper.executemany = _captured_executemany


def stop_capture_after(seconds: float) -> threading.Thread:
    """启动守护定时线程，在抓包窗口结束后刷盘并摘除补丁。

    Args:
        seconds: 抓包持续时间（秒）。

    Returns:
        已启动的守护定时线程对象。
    """

    def _stop() -> None:
        """等待抓包窗口结束，恢复 ``CursorWrapper`` 并关闭日志。"""
        time.sleep(seconds)
        from django.db.backends.utils import CursorWrapper

        CursorWrapper.execute = _original_execute
        CursorWrapper.executemany = _original_executemany
        if _capture is not None:
            _capture.close()
        print(f"[capture] 完成：{_capture.count if _capture else 0} 条 SQL → {CAPTURE_PATH}", flush=True)

    thread = threading.Thread(target=_stop, name="capture-timer", daemon=True)
    thread.start()
    return thread


def main() -> None:
    """安装 SQL 抓包补丁、安排定时收尾并启动 ``runserver --noreload``。"""
    install_capture()
    stop_capture_after(CAPTURE_SECONDS)
    from django.core.management import execute_from_command_line

    argv = ["manage.py", "runserver", *sys.argv[1:], "--noreload"]
    print(f"[capture] runserver 启动，抓包 {CAPTURE_SECONDS:.0f}s → {CAPTURE_PATH}", flush=True)
    execute_from_command_line(argv)


if __name__ == "__main__":
    main()
