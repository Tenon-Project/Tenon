"""Short-lived network observations for one shared download generation."""

import threading
import time
from datetime import datetime, timezone

from django.core.cache import cache
from redis.exceptions import RedisError
from src.util.logger import Log


SAMPLE_INTERVAL = 0.5
SAMPLE_TTL = 3


def _key(attempt):
    return f"pip:transfer:{attempt.pk}:{attempt.generation}"


def read_sample(attempt):
    """Return recent network observations, never the readable-object cursor."""
    if attempt.result != "pending":
        return {}
    try:
        sample = cache.get(_key(attempt))
    except RedisError:
        return {}
    if not sample or time.time() - sample["epoch"] > SAMPLE_TTL:
        return {}
    return {key: sample[key] for key in ("received_bytes", "download_bps", "sampled_at")}


class TransferProgress:
    def __init__(self, attempt):
        self.attempt = attempt
        self._lock = threading.Lock()
        self._retry_at = 0.0
        self.reset()

    def reset(self):
        """Start a new source observation; discarded bytes are not progress."""
        with self._lock:
            self.received = 0
            self._last_bytes = 0
            self._last_time = time.monotonic()
            self._save(0)

    def add(self, size):
        with self._lock:
            self.received += size
            now = time.monotonic()
            elapsed = now - self._last_time
            if elapsed >= SAMPLE_INTERVAL:
                speed = int((self.received - self._last_bytes) / elapsed)
                self._last_bytes = self.received
                self._last_time = now
                self._save(speed)

    def _save(self, speed):
        if time.monotonic() < self._retry_at:
            return
        epoch = time.time()
        sample = {
            "received_bytes": self.received,
            "download_bps": speed,
            "sampled_at": datetime.fromtimestamp(epoch, timezone.utc).isoformat(),
            "epoch": epoch,
        }
        try:
            cache.set(_key(self.attempt), sample, timeout=SAMPLE_TTL)
            self._retry_at = 0.0
        except RedisError as exc:
            # Telemetry is advisory; its outage cannot invalidate a download.
            if not self._retry_at:
                Log.warning("pip 网络进度采样不可用: {}", type(exc).__name__)
            self._retry_at = time.monotonic() + 10

    def finish(self):
        with self._lock:
            self._save(0)
