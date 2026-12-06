"""带全量 SQL 抓包的 runserver 包装器。

节点心跳 / 遥测 / 上行 action 的 SQL 只会出现在 Panel（runserver）进程里，
外部脚本 monkey-patch 不到；本脚本在同一进程内先安装 CursorWrapper 类级
抓包补丁，再以 --noreload 启动真实 ASGI 服务（daphne），使节点 WS handler、
HTTP API、channels 的全部 SQL 落入 jsonl。

用法（先 kill 既有 runserver，确认 :8000 无监听）：

    SQL_CAPTURE_PATH=/tmp/sql_capture_panel.jsonl \
    SQL_CAPTURE_SECONDS=180 \
    python3 scripts/capture_runserver.py 0.0.0.0:8000

抓包窗口结束只写文件、停补丁，服务继续存活。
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

import src.util.logger  # noqa: F401,E402  确保 Loguru sink 先于插件加载

from src.util.logger import Log  # noqa: E402

# 控制台只留关键错误，避免淹没抓包报告
Log.remove()
Log.add(sys.stderr, level="ERROR")

CAPTURE_PATH = os.environ.get("SQL_CAPTURE_PATH", "/tmp/sql_capture_panel.jsonl")
CAPTURE_SECONDS = float(os.environ.get("SQL_CAPTURE_SECONDS", "180"))


class _Capture:
    """线程安全 jsonl 记录器。"""

    def __init__(self, path: str) -> None:
        self._file = open(path, "w", encoding="utf-8")
        self._lock = threading.Lock()
        self.count = 0

    def record(self, sql: str, elapsed_ms: float, error: str = "") -> None:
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
        with self._lock:
            self._file.flush()
            self._file.close()


_capture: _Capture | None = None
_original_execute = None
_original_executemany = None


def _captured_execute(cursor_self, sql, params=None):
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
    """类级补丁 CursorWrapper，覆盖全部线程与连接。"""
    global _capture, _original_execute, _original_executemany
    from django.db.backends.utils import CursorWrapper

    _capture = _Capture(CAPTURE_PATH)
    _original_execute = CursorWrapper.execute
    _original_executemany = CursorWrapper.executemany
    CursorWrapper.execute = _captured_execute
    CursorWrapper.executemany = _captured_executemany


def stop_capture_after(seconds: float) -> threading.Thread:
    """后台线程：窗口结束后写盘并摘除补丁。"""

    def _stop() -> None:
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
    install_capture()
    stop_capture_after(CAPTURE_SECONDS)
    from django.core.management import execute_from_command_line

    argv = ["manage.py", "runserver", *sys.argv[1:], "--noreload"]
    print(f"[capture] runserver 启动，抓包 {CAPTURE_SECONDS:.0f}s → {CAPTURE_PATH}", flush=True)
    execute_from_command_line(argv)


if __name__ == "__main__":
    main()
