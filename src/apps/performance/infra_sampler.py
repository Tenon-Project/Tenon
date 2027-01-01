"""独立低频基础设施采样器（PostgreSQL、Redis、宿主机可获取指标）。

设计约束：
- 仅在后台守护线程中低频运行，绝不在 HTTP/WS 请求路径中调用。
- 不扩大宿主权限；不可获取、无权限或依赖不可用时明确标记为 ``"unknown"``。
- PostgreSQL 采样设置短 ``statement_timeout``，完成后立即释放空闲连接。
"""
from __future__ import annotations

import os
import resource
import shutil
import threading
import time
from typing import Any

from src.apps.performance.db_connections import release_idle_connection
from src.apps.performance.diagnostics import DiagnosticsEngine, get_diagnostics_engine
from src.util.logger import LOG_DIR

DEFAULT_INFRA_SAMPLE_INTERVAL_SECONDS = 15.0


def sample_postgresql() -> dict[str, Any]:
    """采样 PostgreSQL 连接状态、锁等待与 WAL 等待；非 PG 或异常时返回 unknown。"""
    try:
        from django.db import connections

        from django.db import transaction

        db = connections["default"]
        if db.vendor != "postgresql":
            return {"status": "unknown", "reason": f"backend:{db.vendor}"}
        started = time.monotonic()
        with transaction.atomic(), db.cursor() as cursor:
            cursor.execute("SET LOCAL statement_timeout = 1500")
            cursor.execute(
                """
                SELECT
                    COUNT(*) FILTER (WHERE state = 'active') AS active,
                    COUNT(*) FILTER (WHERE state = 'idle') AS idle,
                    COUNT(*) FILTER (WHERE state = 'idle in transaction') AS idle_in_tx,
                    COUNT(*) FILTER (WHERE wait_event_type = 'Lock') AS lock_waiting,
                    COUNT(*) FILTER (WHERE wait_event_type IN ('WAL', 'IO') AND wait_event ILIKE '%WAL%') AS wal_waiting,
                    COALESCE(MAX(EXTRACT(EPOCH FROM (clock_timestamp() - query_start)) * 1000)
                        FILTER (WHERE state = 'active'), 0) AS max_active_query_ms
                FROM pg_stat_activity
                WHERE datname = current_database()
                """
            )
            row = cursor.fetchone()
        probe_ms = round((time.monotonic() - started) * 1000.0, 2)
        if not row:
            return {"status": "unknown", "reason": "empty_result", "probe_ms": probe_ms}
        return {
            "status": "ok",
            "probe_ms": probe_ms,
            "active": int(row[0] or 0),
            "idle": int(row[1] or 0),
            "idle_in_tx": int(row[2] or 0),
            "lock_waiting": int(row[3] or 0),
            "wal_waiting": int(row[4] or 0),
            "max_active_query_ms": round(float(row[5] or 0.0), 2),
        }
    except Exception as exc:
        return {"status": "unknown", "reason": type(exc).__name__}
    finally:
        try:
            release_idle_connection()
        except Exception:
            pass


def sample_redis() -> dict[str, Any]:
    """采样 Redis 命令延迟与持久化状态；不可用或异常时返回 unknown。"""
    try:
        from src.util.redis_client import get_redis_client

        client = get_redis_client(key="sm:diag:probe", write=False)
        started = time.monotonic()
        client.ping()
        ping_ms = round((time.monotonic() - started) * 1000.0, 2)
        persistence: dict[str, Any] = {}
        try:
            info = client.info("persistence")
            if isinstance(info, dict):
                persistence = {
                    "rdb_bgsave_in_progress": int(info.get("rdb_bgsave_in_progress", 0) or 0),
                    "aof_rewrite_in_progress": int(info.get("aof_rewrite_in_progress", 0) or 0),
                    "rdb_last_bgsave_status": str(info.get("rdb_last_bgsave_status", "unknown")),
                    "aof_last_write_status": str(info.get("aof_last_write_status", "unknown")),
                }
        except Exception:
            persistence = {"status": "unknown"}
        return {
            "status": "ok",
            "ping_ms": ping_ms,
            "persistence": persistence,
        }
    except Exception as exc:
        return {"status": "unknown", "reason": type(exc).__name__}


def _read_proc_meminfo() -> dict[str, Any] | None:
    try:
        if not os.path.exists("/proc/meminfo"):
            return None
        values: dict[str, int] = {}
        with open("/proc/meminfo", "r", encoding="ascii", errors="ignore") as handle:
            for line in handle:
                parts = line.split()
                if len(parts) >= 2 and parts[0] in ("MemTotal:", "MemAvailable:"):
                    values[parts[0][:-1]] = int(parts[1]) * 1024
        if "MemTotal" in values and "MemAvailable" in values and values["MemTotal"] > 0:
            used = max(0, values["MemTotal"] - values["MemAvailable"])
            return {
                "total_bytes": values["MemTotal"],
                "available_bytes": values["MemAvailable"],
                "used_pct": round(used * 100.0 / values["MemTotal"], 2),
            }
    except OSError:
        return None
    return None


def sample_host(disk_path: str = LOG_DIR) -> dict[str, Any]:
    """采样无特权可获取的宿主机 CPU 负载、内存与磁盘容量；不可获取项标 unknown。"""
    result: dict[str, Any] = {"status": "ok"}
    try:
        load1, load5, load15 = os.getloadavg()
        result["loadavg"] = [round(load1, 2), round(load5, 2), round(load15, 2)]
        result["cpu_count"] = os.cpu_count() or "unknown"
    except (OSError, AttributeError):
        result["loadavg"] = "unknown"
        result["cpu_count"] = os.cpu_count() or "unknown"

    for name, source in (("io_pressure", "/proc/pressure/io"), ("zfs", "/proc/spl/kstat/zfs/arcstats")):
        try:
            with open(source, encoding="ascii") as stream:
                fields = [line.split() for line in stream]
            if name == "zfs":
                values = {row[0]: int(row[-1]) for row in fields if row and row[0] in {"hits", "misses", "size"}}
            else:
                values = {row[0]: float(row[1].split("=")[1]) for row in fields
                          if len(row) > 1 and row[1].startswith("avg10=")}
            result[name] = values or "unknown"
        except (OSError, ValueError):
            result[name] = "unknown"

    meminfo = _read_proc_meminfo()
    if meminfo is not None:
        result["memory"] = meminfo
    else:
        try:
            rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            result["memory"] = {"process_max_rss": int(rss), "host_memory": "unknown"}
        except Exception:
            result["memory"] = "unknown"

    try:
        target = disk_path if os.path.exists(disk_path) else os.getcwd()
        usage = shutil.disk_usage(target)
        used_pct = round(usage.used * 100.0 / usage.total, 2) if usage.total > 0 else 0.0
        result["disk"] = {
            "total_bytes": usage.total,
            "free_bytes": usage.free,
            "used_pct": used_pct,
        }
    except OSError:
        result["disk"] = "unknown"

    return result


def collect_infra_snapshot() -> dict[str, Any]:
    """采集一次完整的 PG / Redis / 宿主机快照。"""
    return {
        "postgresql": sample_postgresql(),
        "redis": sample_redis(),
        "host": sample_host(),
    }


class InfraSampler:
    """后台低频采样线程：定期把基础设施指标推入诊断引擎。"""

    def __init__(
        self,
        engine: DiagnosticsEngine | None = None,
        *,
        interval_seconds: float | None = None,
    ):
        self._engine = engine or get_diagnostics_engine()
        if interval_seconds is None:
            raw = os.getenv("TENON_DIAGNOSTICS_INFRA_INTERVAL_SECONDS", "").strip()
            try:
                interval_seconds = float(raw) if raw else DEFAULT_INFRA_SAMPLE_INTERVAL_SECONDS
            except ValueError:
                interval_seconds = DEFAULT_INFRA_SAMPLE_INTERVAL_SECONDS
        self._interval = max(1.0, float(interval_seconds))
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._lock = threading.Lock()

    def start(self) -> None:
        if not self._engine.enabled:
            return
        with self._lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._run,
                name="tenon-diagnostics-infra-sampler",
                daemon=True,
            )
            self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        self._stop_event.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)

    def sample_once(self) -> dict[str, Any]:
        snapshot = collect_infra_snapshot()
        self._engine.record_infra_snapshot(snapshot)
        return snapshot

    def _run(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.sample_once()
            except Exception:
                pass
            self._stop_event.wait(self._interval)


_DEFAULT_SAMPLER: InfraSampler | None = None
_DEFAULT_SAMPLER_LOCK = threading.Lock()


def start_diagnostics_runtime() -> None:
    """在 ASGI 引导阶段启动常驻诊断写线程与低频基础设施采样器。"""
    global _DEFAULT_SAMPLER
    engine = get_diagnostics_engine()
    if not engine.enabled:
        return
    engine.start()
    with _DEFAULT_SAMPLER_LOCK:
        if _DEFAULT_SAMPLER is None:
            _DEFAULT_SAMPLER = InfraSampler(engine)
        _DEFAULT_SAMPLER.start()
