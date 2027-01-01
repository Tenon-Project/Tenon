"""Bounded best-effort historical telemetry, independent of plugin worker queues."""
from __future__ import annotations

import atexit
from collections import deque
import json
import threading
import time

from src.util.logger import Log


def _write_records(records: list[dict[str, object]]) -> int:
    from src.apps.tdengine import degradation
    from src.apps.tdengine.query import TDengineQuery
    from src.util.background_loop import run_in_background_loop

    mode = degradation.current_mode()
    # An explicitly unconfigured installation intentionally uses its primary DB.
    if mode.enabled and mode.degraded:
        return 0
    return int(run_in_background_loop(
        TDengineQuery.write_plugin_metrics(records, allow_fallback=not mode.enabled),
        timeout=5,
    ))


class HistoricalMetricsQueue:
    """A process-local queue with one writer and bounded outstanding work."""

    def __init__(self, writer=_write_records, *, max_batches=128, max_bytes=2 * 1024 * 1024):
        self._writer = writer
        self._max_batches = max_batches
        self._max_bytes = max_bytes
        self._condition = threading.Condition()
        self._pending = deque()
        self._bytes = 0
        self._batches = 0
        self._thread = None
        self._closed = False
        self._accepted = self._written = self._dropped = 0
        self._sync_written = self._sync_dropped = 0
        self._writer_gate = threading.BoundedSemaphore(1)
        self._last_warning = float("-inf")
        self._retry_after = 0.0

    def _drop(self, count: int, *, synchronous=False) -> None:
        if synchronous:
            self._sync_dropped += count
        else:
            self._dropped += count
        # Do not log each lost sample during outages or queue saturation.
        now = time.monotonic()
        if now - self._last_warning >= 60:
            self._last_warning = now
            Log.warning(f"Historical telemetry samples dropped: total={self._dropped + self._sync_dropped}")

    @staticmethod
    def _payload_size(records: list[dict[str, object]]) -> int | None:
        # Bound CPU and memory before serializing an untrusted payload.
        if len(records) > 256 or any(
            (isinstance(value, str) and len(value) > 512)
            or (isinstance(value, int) and value.bit_length() > 64)
            for record in records for value in record.values()
        ):
            return None
        return len(json.dumps(records, ensure_ascii=False).encode())

    def submit(self, records: list[dict[str, object]]) -> int:
        count = len(records)
        if not count:
            return 0
        size = self._payload_size(records)
        with self._condition:
            if size is None:
                self._drop(count)
                return 0
            if self._closed or self._batches >= self._max_batches or self._bytes + size > self._max_bytes:
                self._drop(count)
                return 0
            self._pending.append((records, size))
            self._bytes += size
            self._batches += 1
            self._accepted += count
            if self._thread is None:
                self._thread = threading.Thread(target=self._run, name="tenon-historical-metrics", daemon=True)
                self._thread.start()
            self._condition.notify()
        return count

    def write_now(self, records: list[dict[str, object]]) -> int:
        """Write optional history with bounded concurrent I/O and report only confirmed writes."""
        count = len(records)
        if not count:
            return 0
        size = self._payload_size(records)
        with self._condition:
            if self._closed or size is None or size > self._max_bytes:
                self._drop(count, synchronous=True)
                return 0
        if not self._writer_gate.acquire(blocking=False):
            with self._condition:
                self._drop(count, synchronous=True)
            return 0
        try:
            written = self._write_bounded(records)
        finally:
            self._writer_gate.release()
        with self._condition:
            self._sync_written += written
            if written < count:
                self._drop(count - written, synchronous=True)
        return written

    def _write_bounded(self, records: list[dict[str, object]]) -> int:
        from src.apps.tdengine.exceptions import TDengineConnectionError
        from src.apps.tdengine.client import TDengineHistoryBusyError, TDengineHistoryTimeoutError

        if time.monotonic() < self._retry_after:
            return 0
        try:
            return min(len(records), max(0, int(self._writer(records))))
        except (ConnectionError, TimeoutError, TDengineConnectionError, TDengineHistoryBusyError, TDengineHistoryTimeoutError):
            self._retry_after = time.monotonic() + 5
            return 0
        except Exception:
            return 0

    def _run(self) -> None:
        from django.db import connections

        try:
            while True:
                with self._condition:
                    while not self._pending and not self._closed:
                        if not self._condition.wait(timeout=30):
                            self._thread = None
                            return
                    if self._closed:
                        return
                    records, size = self._pending.popleft()
                written = 0
                try:
                    if self._writer_gate.acquire(timeout=0.1):
                        try:
                            written = self._write_bounded(records)
                        finally:
                            self._writer_gate.release()
                finally:
                    try:
                        connections.close_all()
                    finally:
                        with self._condition:
                            self._bytes -= size
                            self._batches -= 1
                            self._written += written
                            if written < len(records):
                                self._drop(len(records) - written)
                            self._condition.notify_all()
        finally:
            connections.close_all()

    def stats(self) -> dict[str, int]:
        with self._condition:
            return dict(accepted=self._accepted, written=self._written, dropped=self._dropped,
                        synchronous_written=self._sync_written, synchronous_dropped=self._sync_dropped,
                        outstanding_batches=self._batches, outstanding_bytes=self._bytes)

    def close(self) -> None:
        """Discard pending samples on orderly process shutdown."""
        with self._condition:
            self._closed = True
            while self._pending:
                records, size = self._pending.popleft()
                self._bytes -= size
                self._batches -= 1
                self._drop(len(records))
            self._condition.notify_all()
            thread = self._thread
        if thread is not None and thread is not threading.current_thread():
            thread.join(timeout=6)


historical_metrics = HistoricalMetricsQueue()
atexit.register(historical_metrics.close)
