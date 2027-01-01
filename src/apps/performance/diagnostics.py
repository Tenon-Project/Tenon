"""常驻全链路诊断日志系统（仅写后台诊断日志，不暴露可视化页面）。

特性：
- 通过环境变量独立开关、降采样与配置阈值。
- 复用 ``src.util.logger`` 的日志清理策略，独立目录与容量上限，不干扰业务日志与审计日志。
- 有界异步队列 + 后台写线程：队列满或磁盘慢/满时合并或丢弃样本并统计丢弃数与缺失区间，
  绝不阻塞业务请求。
- 每分钟输出结构化汇总；保留异常前后各 30 秒的有界采样窗口；持续故障合并限频并记录
  开始、持续与恢复。
- 严禁记录请求正文、完整 URL 查询参数、原始 SQL 或任何凭证。
"""
from __future__ import annotations

import atexit
import glob
import json
import os
import queue
import random
import threading
import time
from collections import defaultdict, deque
from contextlib import contextmanager
from contextvars import ContextVar
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from src.apps.s3_storage.tickets import redact_ticket_path
from src.util.logger import LOG_DIR, _prune_log_paths

DEFAULT_DIAG_DIR = str(Path(LOG_DIR) / "diagnostics")
DEFAULT_DIAG_MAX_FILE_BYTES = 20 * 1024 * 1024  # 20 MB
DEFAULT_DIAG_MAX_TOTAL_BYTES = 100 * 1024 * 1024  # 100 MB
DEFAULT_DIAG_RETENTION_DAYS = 14
DEFAULT_DIAG_QUEUE_SIZE = 2048
DEFAULT_DIAG_SUMMARY_INTERVAL_SECONDS = 60.0
DEFAULT_DIAG_ANOMALY_WINDOW_SECONDS = 30.0
DEFAULT_DIAG_QUEUE_WARN_MS = 500.0
DEFAULT_DIAG_SLOW_REQUEST_MS = 1000.0
DEFAULT_DIAG_LOOP_LAG_MS = 200.0
DEFAULT_DIAG_FAULT_COOLDOWN_SECONDS = 10.0
DEFAULT_DIAG_RING_SIZE = 512
DEFAULT_DIAG_POST_WINDOW_MAX_SAMPLES = 256


def _parse_bool_env(name: str, default: bool) -> bool:
    raw = os.getenv(name, "").strip().lower()
    if not raw:
        return default
    if raw in {"1", "true", "yes", "on"}:
        return True
    if raw in {"0", "false", "no", "off"}:
        return False
    return default


def _parse_positive_float_env(name: str, default: float) -> float:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        val = float(raw)
    except ValueError:
        return default
    return val if val > 0 else default


def _parse_positive_int_env(name: str, default: int) -> int:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        val = int(raw)
    except ValueError:
        return default
    return val if val > 0 else default


def _parse_sample_rate_env(name: str, default: float = 1.0) -> float:
    raw = os.getenv(name, "").strip()
    if not raw:
        return default
    try:
        val = float(raw)
    except ValueError:
        return default
    if val < 0.0:
        return 0.0
    if val > 1.0:
        return 1.0
    return val


def sanitize_diag_path(path: str) -> str:
    """规范化诊断路径：剥离查询串、脱敏票据路径并截断超长片段。"""
    raw = str(path or "/").split("?", 1)[0].split("#", 1)[0]
    cleaned = redact_ticket_path(raw)
    if len(cleaned) > 256:
        return cleaned[:256]
    return cleaned or "/"


@dataclass(frozen=True)
class DiagnosticsConfig:
    """诊断系统运行参数（支持从环境变量构造，便于单测隔离）。"""

    enabled: bool = True
    log_dir: str = DEFAULT_DIAG_DIR
    max_file_bytes: int = DEFAULT_DIAG_MAX_FILE_BYTES
    max_total_bytes: int = DEFAULT_DIAG_MAX_TOTAL_BYTES
    retention_days: int = DEFAULT_DIAG_RETENTION_DAYS
    queue_size: int = DEFAULT_DIAG_QUEUE_SIZE
    summary_interval_seconds: float = DEFAULT_DIAG_SUMMARY_INTERVAL_SECONDS
    anomaly_window_seconds: float = DEFAULT_DIAG_ANOMALY_WINDOW_SECONDS
    queue_warn_ms: float = DEFAULT_DIAG_QUEUE_WARN_MS
    slow_request_ms: float = DEFAULT_DIAG_SLOW_REQUEST_MS
    loop_lag_warn_ms: float = DEFAULT_DIAG_LOOP_LAG_MS
    sample_rate: float = 1.0
    fault_cooldown_seconds: float = DEFAULT_DIAG_FAULT_COOLDOWN_SECONDS
    ring_size: int = DEFAULT_DIAG_RING_SIZE
    post_window_max_samples: int = DEFAULT_DIAG_POST_WINDOW_MAX_SAMPLES

    @classmethod
    def from_env(cls) -> "DiagnosticsConfig":
        return cls(
            enabled=_parse_bool_env("TENON_DIAGNOSTICS_ENABLED", True),
            log_dir=os.getenv("TENON_DIAGNOSTICS_LOG_DIR", "").strip() or DEFAULT_DIAG_DIR,
            max_file_bytes=_parse_positive_int_env(
                "TENON_DIAGNOSTICS_LOG_MAX_FILE_BYTES", DEFAULT_DIAG_MAX_FILE_BYTES
            ),
            max_total_bytes=_parse_positive_int_env(
                "TENON_DIAGNOSTICS_LOG_MAX_TOTAL_BYTES", DEFAULT_DIAG_MAX_TOTAL_BYTES
            ),
            retention_days=_parse_positive_int_env(
                "TENON_DIAGNOSTICS_LOG_RETENTION_DAYS", DEFAULT_DIAG_RETENTION_DAYS
            ),
            queue_size=_parse_positive_int_env("TENON_DIAGNOSTICS_QUEUE_SIZE", DEFAULT_DIAG_QUEUE_SIZE),
            summary_interval_seconds=_parse_positive_float_env(
                "TENON_DIAGNOSTICS_SUMMARY_INTERVAL_SECONDS", DEFAULT_DIAG_SUMMARY_INTERVAL_SECONDS
            ),
            anomaly_window_seconds=_parse_positive_float_env(
                "TENON_DIAGNOSTICS_ANOMALY_WINDOW_SECONDS", DEFAULT_DIAG_ANOMALY_WINDOW_SECONDS
            ),
            queue_warn_ms=_parse_positive_float_env(
                "TENON_DIAGNOSTICS_QUEUE_WARN_MS", DEFAULT_DIAG_QUEUE_WARN_MS
            ),
            slow_request_ms=_parse_positive_float_env(
                "TENON_DIAGNOSTICS_SLOW_REQUEST_MS", DEFAULT_DIAG_SLOW_REQUEST_MS
            ),
            loop_lag_warn_ms=_parse_positive_float_env(
                "TENON_DIAGNOSTICS_LOOP_LAG_MS", DEFAULT_DIAG_LOOP_LAG_MS
            ),
            sample_rate=_parse_sample_rate_env("TENON_DIAGNOSTICS_SAMPLE_RATE", 1.0),
            fault_cooldown_seconds=_parse_positive_float_env(
                "TENON_DIAGNOSTICS_FAULT_COOLDOWN_SECONDS", DEFAULT_DIAG_FAULT_COOLDOWN_SECONDS
            ),
        )


@dataclass
class RequestTimingTrace:
    """单次 HTTP 请求的全链路分段计时上下文（绝不持有请求体、SQL 文本或凭证）。"""

    request_id: str = ""
    method: str = ""
    path: str = "/"
    lane: str = "unclassified"
    asgi_queue_ms: float = 0.0
    asgi_exec_ms: float = 0.0
    rejected_reason: str = ""
    django_auth_ms: float = 0.0
    django_db_ms: float = 0.0
    django_db_queries: int = 0
    sandbox_wait_ms: float = 0.0
    sandbox_exec_ms: float = 0.0
    sandbox_calls: int = 0
    status_code: int = 0
    active_in_lane: int = 0
    waiting_in_lane: int = 0
    is_stream: bool = False
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False)

    def add_db_time(self, elapsed_ms: float) -> None:
        with self._lock:
            self.django_db_ms += max(0.0, elapsed_ms)
            self.django_db_queries += 1

    def add_sandbox_timing(self, wait_ms: float, exec_ms: float) -> None:
        with self._lock:
            self.sandbox_wait_ms += max(0.0, wait_ms)
            self.sandbox_exec_ms += max(0.0, exec_ms)
            self.sandbox_calls += 1

    def to_sample(self, ts: float) -> dict[str, Any]:
        return {
            "type": "http_sample",
            "ts": round(ts, 3),
            "request_id": self.request_id,
            "method": self.method,
            "path": sanitize_diag_path(self.path),
            "lane": self.lane,
            "status": self.status_code,
            "rejected_reason": self.rejected_reason,
            "asgi_queue_ms": round(self.asgi_queue_ms, 2),
            "asgi_exec_ms": round(self.asgi_exec_ms, 2),
            "total_ms": round(self.asgi_queue_ms + self.asgi_exec_ms, 2),
            "django_auth_ms": round(self.django_auth_ms, 2),
            "django_db_ms": round(self.django_db_ms, 2),
            "django_db_queries": self.django_db_queries,
            "sandbox_wait_ms": round(self.sandbox_wait_ms, 2),
            "sandbox_exec_ms": round(self.sandbox_exec_ms, 2),
            "sandbox_calls": self.sandbox_calls,
            "active_in_lane": self.active_in_lane,
            "waiting_in_lane": self.waiting_in_lane,
        }


_CURRENT_TRACE: ContextVar[RequestTimingTrace | None] = ContextVar(
    "tenon_diag_request_trace", default=None
)


def get_current_trace() -> RequestTimingTrace | None:
    return _CURRENT_TRACE.get()


@contextmanager
def bind_request_trace(trace: RequestTimingTrace):
    token = _CURRENT_TRACE.set(trace)
    try:
        yield trace
    finally:
        _CURRENT_TRACE.reset(token)


def record_sandbox_timing(wait_ms: float, exec_ms: float) -> None:
    """将单次插件沙箱排队与执行耗时归入当前请求的诊断上下文。"""
    trace = _CURRENT_TRACE.get()
    if trace is not None:
        trace.add_sandbox_timing(wait_ms, exec_ms)


def _percentile(sorted_values: list[float], pct: float) -> float:
    if not sorted_values:
        return 0.0
    if len(sorted_values) == 1:
        return round(sorted_values[0], 2)
    index = int(round((pct / 100.0) * (len(sorted_values) - 1)))
    index = max(0, min(len(sorted_values) - 1, index))
    return round(sorted_values[index], 2)


class _BoundedDiagnosticFileWriter:
    """受容量上限与按天轮换保护的诊断 JSONL 文件写入器。"""

    def __init__(self, log_dir: str, max_file_bytes: int, max_total_bytes: int, retention_days: int):
        self._log_dir = log_dir
        self._max_file_bytes = max(1024, int(max_file_bytes))
        self._max_total_bytes = max(self._max_file_bytes, int(max_total_bytes))
        self._retention_days = max(1, int(retention_days))
        self._current_date = ""
        self._current_path = ""
        self._current_size = 0
        self._file = None
        self._write_errors = 0
        self._gap_started_at: float | None = None
        self._missing_intervals: list[dict[str, float]] = []

    @property
    def write_errors(self) -> int:
        return self._write_errors

    def snapshot_and_clear_missing_intervals(self, now: float) -> list[dict[str, float]]:
        items = list(self._missing_intervals)
        self._missing_intervals.clear()
        if self._gap_started_at is not None:
            items.append({
                "start": round(self._gap_started_at, 3),
                "end": round(now, 3),
                "reason": "disk_write_error",
            })
        return items

    def restore_missing_intervals(self, items: list[dict[str, float]]) -> None:
        if items:
            self._missing_intervals = items + self._missing_intervals

    def _ensure_file(self, now: float) -> None:
        date_str = time.strftime("%Y-%m-%d", time.localtime(now))
        pid = os.getpid()
        if self._file is not None and date_str == self._current_date and self._current_size < self._max_file_bytes:
            return
        self.close()
        os.makedirs(self._log_dir, exist_ok=True)
        base = os.path.join(self._log_dir, f"diag-{date_str}.{pid}")
        if date_str == self._current_date and self._current_path:
            ts_tag = int(now * 1000)
            target = f"{base}.{ts_tag}.jsonl"
        else:
            target = f"{base}.jsonl"
            if os.path.exists(target) and os.path.getsize(target) >= self._max_file_bytes:
                target = f"{base}.{int(now * 1000)}.jsonl"
        self._prune()
        self._file = open(target, "a", encoding="utf-8")
        self._current_date = date_str
        self._current_path = target
        self._current_size = self._file.tell()

    def _prune(self) -> None:
        try:
            paths = glob.glob(os.path.join(self._log_dir, "*.jsonl"))
            _prune_log_paths(
                paths,
                days=self._retention_days,
                max_total_bytes=self._max_total_bytes,
                preserve_latest=True,
            )
        except Exception:
            pass

    def write_record(self, payload: dict[str, Any], *, now: float | None = None) -> bool:
        ts = time.time() if now is None else now
        line = json.dumps(payload, ensure_ascii=False, separators=(",", ":")) + "\n"
        encoded_len = len(line.encode("utf-8", errors="replace"))
        try:
            self._ensure_file(ts)
            assert self._file is not None
            self._file.write(line)
            self._file.flush()
            self._current_size += encoded_len
            if self._gap_started_at is not None:
                self._missing_intervals.append({
                    "start": round(self._gap_started_at, 3),
                    "end": round(ts, 3),
                })
                self._gap_started_at = None
            return True
        except OSError:
            self._write_errors += 1
            if self._gap_started_at is None:
                self._gap_started_at = ts
            self.close()
            return False

    def close(self) -> None:
        if self._file is not None:
            try:
                self._file.close()
            except OSError:
                pass
            self._file = None


class DiagnosticsEngine:
    """常驻全链路诊断采集与后台落盘引擎。"""

    def __init__(self, config: DiagnosticsConfig | None = None):
        self.config = config or DiagnosticsConfig.from_env()
        self._queue: queue.Queue[dict[str, Any]] = queue.Queue(maxsize=self.config.queue_size)
        self._writer = _BoundedDiagnosticFileWriter(
            self.config.log_dir,
            self.config.max_file_bytes,
            self.config.max_total_bytes,
            self.config.retention_days,
        )
        self._stop_event = threading.Event()
        self._thread: threading.Thread | None = None
        self._start_lock = threading.Lock()
        self._drop_lock = threading.Lock()
        self._dropped_samples = 0
        self._drop_gap_started_at: float | None = None

        # 仅在后台写线程内访问的状态（无锁热路径）：
        self._ring: deque[dict[str, Any]] = deque(maxlen=self.config.ring_size)
        self._post_window_until: float = 0.0
        self._post_window_emitted: int = 0
        self._active_faults: dict[tuple[str, str], dict[str, Any]] = {}
        self._last_summary_at: float = time.time()
        self._window_started_at: float = self._last_summary_at
        self._lane_totals: dict[str, list[float]] = defaultdict(list)
        self._lane_queues: dict[str, list[float]] = defaultdict(list)
        self._lane_rejects: dict[str, dict[str, int]] = defaultdict(lambda: defaultdict(int))
        self._lane_counts: dict[str, int] = defaultdict(int)
        self._lane_5xx: dict[str, int] = defaultdict(int)
        self._lane_max_active: dict[str, int] = defaultdict(int)
        self._lane_max_waiting: dict[str, int] = defaultdict(int)
        self._stream_stats: dict[str, dict[str, Any]] = defaultdict(
            lambda: {
                "connects": 0,
                "disconnects": 0,
                "rejected": 0,
                "heartbeats": 0,
                "first_byte_ms": [],
            }
        )
        self._max_loop_lag_ms: float = 0.0
        self._loop_lag_events: int = 0
        self._latest_infra: dict[str, Any] = {
            "postgresql": {"status": "unknown"},
            "redis": {"status": "unknown"},
            "host": {"status": "unknown"},
        }

    @property
    def enabled(self) -> bool:
        return self.config.enabled

    @property
    def dropped_samples(self) -> int:
        with self._drop_lock:
            return self._dropped_samples

    def start(self) -> None:
        if not self.config.enabled:
            return
        with self._start_lock:
            if self._thread is not None and self._thread.is_alive():
                return
            self._stop_event.clear()
            self._thread = threading.Thread(
                target=self._run_loop,
                name="tenon-diagnostics-writer",
                daemon=True,
            )
            self._thread.start()

    def stop(self, timeout: float = 2.0) -> None:
        self._stop_event.set()
        thread = self._thread
        if thread is not None and thread.is_alive():
            thread.join(timeout=timeout)
        self.drain_sync(flush_summary=True)
        self._writer.close()

    def _enqueue(self, event: dict[str, Any]) -> bool:
        if not self.config.enabled:
            return False
        try:
            self._queue.put_nowait(event)
            return True
        except queue.Full:
            now = time.time()
            with self._drop_lock:
                self._dropped_samples += 1
                if self._drop_gap_started_at is None:
                    self._drop_gap_started_at = now
            return False

    def record_http_trace(self, trace: RequestTimingTrace) -> None:
        """记录已完成的 HTTP 请求分段计时。"""
        if not self.config.enabled or trace.is_stream:
            return
        is_anomaly = self._is_http_anomaly(trace)
        if not is_anomaly and self.config.sample_rate < 1.0:
            if random.random() > self.config.sample_rate:
                return
        sample = trace.to_sample(time.time())
        sample["_anomaly"] = is_anomaly
        self._enqueue(sample)

    def record_stream_event(
        self,
        *,
        kind: str,
        phase: str,
        path: str,
        request_id: str = "",
        duration_ms: float = 0.0,
        detail: str = "",
    ) -> None:
        """记录 SSE 或 WebSocket 的建连、首包、心跳、断开或拒绝事件（不计为慢请求）。"""
        if not self.config.enabled:
            return
        self._enqueue({
            "type": "stream_event",
            "ts": round(time.time(), 3),
            "kind": kind,
            "phase": phase,
            "path": sanitize_diag_path(path),
            "request_id": request_id,
            "duration_ms": round(max(0.0, duration_ms), 2),
            "detail": str(detail or "")[:128],
        })

    def record_loop_lag(self, lag_ms: float, *, pid: int, thread_id: int) -> None:
        """记录 asyncio 事件循环停顿。"""
        if not self.config.enabled:
            return
        self._enqueue({
            "type": "loop_lag",
            "ts": round(time.time(), 3),
            "lag_ms": round(max(0.0, lag_ms), 2),
            "pid": pid,
            "thread_id": thread_id,
        })

    def record_infra_snapshot(self, snapshot: dict[str, Any]) -> None:
        """记录独立低频采样器上报的 PG / Redis / 宿主机指标。"""
        if not self.config.enabled:
            return
        self._enqueue({
            "type": "infra_snapshot",
            "ts": round(time.time(), 3),
            "snapshot": snapshot,
        })

    def _is_http_anomaly(self, trace: RequestTimingTrace) -> bool:
        if trace.rejected_reason:
            return True
        if trace.status_code >= 500:
            return True
        if trace.asgi_queue_ms >= self.config.queue_warn_ms:
            return True
        if (trace.asgi_queue_ms + trace.asgi_exec_ms) >= self.config.slow_request_ms:
            return True
        return False

    def _run_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                event = self._queue.get(timeout=0.5)
                self._process_event(event)
            except queue.Empty:
                pass
            now = time.time()
            self._check_fault_recoveries(now)
            if now - self._last_summary_at >= self.config.summary_interval_seconds:
                self._flush_summary(now)

    def drain_sync(self, *, flush_summary: bool = False) -> None:
        """同步消费当前队列（主要用于关闭收尾与单元测试确定性验证）。"""
        while True:
            try:
                event = self._queue.get_nowait()
            except queue.Empty:
                break
            self._process_event(event)
        now = time.time()
        self._check_fault_recoveries(now)
        if flush_summary:
            self._flush_summary(now)

    def _process_event(self, event: dict[str, Any]) -> None:
        etype = event.get("type")
        now = float(event.get("ts") or time.time())

        if etype == "http_sample":
            is_anomaly = bool(event.pop("_anomaly", False))
            lane = str(event.get("lane") or "unclassified")
            self._lane_counts[lane] += 1
            total_ms = float(event.get("total_ms") or 0.0)
            queue_ms = float(event.get("asgi_queue_ms") or 0.0)
            # 限制单分钟分位数组大小防止极端突发占用过多内存
            if len(self._lane_totals[lane]) < 4096:
                self._lane_totals[lane].append(total_ms)
            if len(self._lane_queues[lane]) < 4096:
                self._lane_queues[lane].append(queue_ms)
            reason = str(event.get("rejected_reason") or "")
            if reason:
                self._lane_rejects[lane][reason] += 1
            if int(event.get("status") or 0) >= 500:
                self._lane_5xx[lane] += 1
            self._lane_max_active[lane] = max(
                self._lane_max_active[lane], int(event.get("active_in_lane") or 0)
            )
            self._lane_max_waiting[lane] = max(
                self._lane_max_waiting[lane], int(event.get("waiting_in_lane") or 0)
            )

            if is_anomaly:
                self._handle_anomaly(
                    fault_key=("http", lane),
                    trigger_event=event,
                    now=now,
                )
            else:
                self._ring.append(event)
                if now <= self._post_window_until and self._post_window_emitted < self.config.post_window_max_samples:
                    self._post_window_emitted += 1
                    self._writer.write_record(
                        {**event, "type": "window_sample", "window": "post"},
                        now=now,
                    )
            return

        if etype == "stream_event":
            kind = str(event.get("kind") or "stream")
            phase = str(event.get("phase") or "")
            bucket = self._stream_stats[kind]
            if phase == "connect":
                bucket["connects"] += 1
            elif phase == "disconnect":
                bucket["disconnects"] += 1
            elif phase == "rejected":
                bucket["rejected"] += 1
                self._handle_anomaly(fault_key=("stream", kind), trigger_event=event, now=now)
            elif phase == "heartbeat":
                bucket["heartbeats"] += 1
            elif phase == "first_byte":
                if len(bucket["first_byte_ms"]) < 1024:
                    bucket["first_byte_ms"].append(float(event.get("duration_ms") or 0.0))
            return

        if etype == "loop_lag":
            lag_ms = float(event.get("lag_ms") or 0.0)
            self._loop_lag_events += 1
            self._max_loop_lag_ms = max(self._max_loop_lag_ms, lag_ms)
            if lag_ms >= self.config.loop_lag_warn_ms:
                self._handle_anomaly(fault_key=("loop_lag", "asgi"), trigger_event=event, now=now)
            return

        if etype == "infra_snapshot":
            self._latest_infra = event.get("snapshot") or self._latest_infra
            if now <= self._post_window_until:
                self._writer.write_record(event, now=now)

    def _handle_anomaly(
        self,
        *,
        fault_key: tuple[str, str],
        trigger_event: dict[str, Any],
        now: float,
    ) -> None:
        was_in_window = now <= self._post_window_until
        self._post_window_until = max(self._post_window_until, now + self.config.anomaly_window_seconds)
        if not was_in_window:
            self._post_window_emitted = 0
            # 刷出异常前 30 秒内的环缓冲上下文样本
            cutoff = now - self.config.anomaly_window_seconds
            pre_samples = [item for item in self._ring if float(item.get("ts") or 0.0) >= cutoff]
            self._ring.clear()
            for sample in pre_samples:
                self._writer.write_record(
                    {**sample, "type": "window_sample", "window": "pre"},
                    now=now,
                )

        fault = self._active_faults.get(fault_key)
        if fault is None:
            self._active_faults[fault_key] = {
                "started_at": now,
                "last_seen_at": now,
                "last_emitted_at": now,
                "suppressed": 0,
                "count": 1,
            }
            self._writer.write_record(
                {
                    "type": "incident",
                    "state": "start",
                    "fault_kind": fault_key[0],
                    "fault_scope": fault_key[1],
                    "started_at": round(now, 3),
                    "trigger": trigger_event,
                    "infra": self._latest_infra,
                },
                now=now,
            )
            return

        fault["last_seen_at"] = now
        fault["count"] += 1
        if now - fault["last_emitted_at"] >= self.config.fault_cooldown_seconds:
            suppressed = fault["suppressed"]
            fault["suppressed"] = 0
            fault["last_emitted_at"] = now
            self._writer.write_record(
                {
                    "type": "incident",
                    "state": "ongoing",
                    "fault_kind": fault_key[0],
                    "fault_scope": fault_key[1],
                    "started_at": round(fault["started_at"], 3),
                    "duration_s": round(now - fault["started_at"], 2),
                    "occurrences": fault["count"],
                    "suppressed_since_last": suppressed,
                    "latest": trigger_event,
                    "infra": self._latest_infra,
                },
                now=now,
            )
        else:
            fault["suppressed"] += 1

    def _check_fault_recoveries(self, now: float) -> None:
        recovered_keys = [
            key
            for key, fault in self._active_faults.items()
            if now - fault["last_seen_at"] >= self.config.anomaly_window_seconds
        ]
        for key in recovered_keys:
            fault = self._active_faults.pop(key)
            self._writer.write_record(
                {
                    "type": "incident",
                    "state": "recovered",
                    "fault_kind": key[0],
                    "fault_scope": key[1],
                    "started_at": round(fault["started_at"], 3),
                    "recovered_at": round(now, 3),
                    "duration_s": round(fault["last_seen_at"] - fault["started_at"], 2),
                    "total_occurrences": fault["count"],
                },
                now=now,
            )

    def _flush_summary(self, now: float) -> None:
        with self._drop_lock:
            dropped = self._dropped_samples
            self._dropped_samples = 0
            drop_gap_start = self._drop_gap_started_at
            self._drop_gap_started_at = None

        missing_intervals = self._writer.snapshot_and_clear_missing_intervals(now)
        if drop_gap_start is not None:
            missing_intervals.append({
                "start": round(drop_gap_start, 3),
                "end": round(now, 3),
                "reason": "queue_overflow",
            })

        lanes_summary: dict[str, Any] = {}
        for lane, count in self._lane_counts.items():
            totals = sorted(self._lane_totals.get(lane, ()))
            queues = sorted(self._lane_queues.get(lane, ()))
            lanes_summary[lane] = {
                "count": count,
                "p50_ms": _percentile(totals, 50),
                "p95_ms": _percentile(totals, 95),
                "max_ms": round(totals[-1], 2) if totals else 0.0,
                "queue_p95_ms": _percentile(queues, 95),
                "queue_max_ms": round(queues[-1], 2) if queues else 0.0,
                "max_active": self._lane_max_active.get(lane, 0),
                "max_waiting": self._lane_max_waiting.get(lane, 0),
                "status_5xx": self._lane_5xx.get(lane, 0),
                "rejected": dict(self._lane_rejects.get(lane, {})),
            }

        streams_summary: dict[str, Any] = {}
        for kind, bucket in self._stream_stats.items():
            fb = sorted(bucket["first_byte_ms"])
            streams_summary[kind] = {
                "connects": bucket["connects"],
                "disconnects": bucket["disconnects"],
                "rejected": bucket["rejected"],
                "heartbeats": bucket["heartbeats"],
                "first_byte_p95_ms": _percentile(fb, 95),
            }

        summary = {
            "type": "summary",
            "window_start": round(self._window_started_at, 3),
            "window_end": round(now, 3),
            "pid": os.getpid(),
            "lanes": lanes_summary,
            "streams": streams_summary,
            "loop_lag": {
                "events": self._loop_lag_events,
                "max_ms": round(self._max_loop_lag_ms, 2),
            },
            "dropped_samples": dropped,
            "writer_errors": self._writer.write_errors,
            "missing_intervals": missing_intervals,
            "infra": self._latest_infra,
        }
        self._writer.write_record(summary, now=now)

        # 重置分钟窗口统计
        self._window_started_at = now
        self._last_summary_at = now
        self._lane_totals.clear()
        self._lane_queues.clear()
        self._lane_rejects.clear()
        self._lane_counts.clear()
        self._lane_5xx.clear()
        self._lane_max_active.clear()
        self._lane_max_waiting.clear()
        self._stream_stats.clear()
        self._max_loop_lag_ms = 0.0
        self._loop_lag_events = 0


_DEFAULT_ENGINE: DiagnosticsEngine | None = None
_DEFAULT_ENGINE_LOCK = threading.Lock()


def get_diagnostics_engine() -> DiagnosticsEngine:
    global _DEFAULT_ENGINE
    with _DEFAULT_ENGINE_LOCK:
        if _DEFAULT_ENGINE is None:
            _DEFAULT_ENGINE = DiagnosticsEngine(DiagnosticsConfig.from_env())
            atexit.register(_DEFAULT_ENGINE.stop)
        return _DEFAULT_ENGINE


def reset_diagnostics_engine(config: DiagnosticsConfig | None = None) -> DiagnosticsEngine:
    """重置全局诊断引擎（主要用于测试隔离）。"""
    global _DEFAULT_ENGINE
    with _DEFAULT_ENGINE_LOCK:
        if _DEFAULT_ENGINE is not None:
            _DEFAULT_ENGINE.stop(timeout=0.5)
        _DEFAULT_ENGINE = DiagnosticsEngine(config or DiagnosticsConfig.from_env())
        return _DEFAULT_ENGINE
