"""单次共享下载代次的短时网络观测（Redis 采样，短 TTL）。"""

import threading
import time
from datetime import datetime, timezone

from django.core.cache import cache
from redis.exceptions import RedisError
from src.util.logger import Log


SAMPLE_INTERVAL = 0.5
SAMPLE_TTL = 3


def _key(attempt):
    """构造进度采样缓存键（按下载尝试与代次隔离）。"""
    return f"pip:transfer:{attempt.pk}:{attempt.generation}"


def read_sample(attempt):
    """返回近期网络观测样本（不含可读对象游标）。"""
    if attempt.result != "pending":
        return {}
    try:
        sample = cache.get(_key(attempt))
    except RedisError:
        return {}
    if not sample or time.time() - sample["epoch"] > SAMPLE_TTL:
        return {}
    return {key: sample[key] for key in ("received_bytes", "download_bps", "sampled_at", "download_workers") if key in sample}


class TransferProgress:
    """单代次下载的进度采样器（限速写 Redis，故障降级不影响下载）。"""

    def __init__(self, attempt):
        """绑定下载尝试并初始化采样状态。"""
        self.attempt = attempt
        self._lock = threading.Lock()
        self._retry_at = 0.0
        self.reset()

    def reset(self):
        """开始新来源的观测；被丢弃的字节不计入进度。"""
        with self._lock:
            self.received = 0
            self.download_workers = 1
            self._last_bytes = 0
            self._last_time = time.monotonic()
            self._save(0)

    def set_workers(self, workers):
        """记录已选择的下载方式；分片线程共享同一个速率采样器。"""
        with self._lock:
            self.download_workers = workers
            self._save(0)

    def add(self, size):
        """累加已收字节；到达采样间隔时刷新速率样本。"""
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
        """写入采样到 Redis（失败进入 10 秒退避，不影响下载）。"""
        if time.monotonic() < self._retry_at:
            return
        epoch = time.time()
        sample = {
            "received_bytes": self.received,
            "download_bps": speed,
            "download_workers": self.download_workers,
            "sampled_at": datetime.fromtimestamp(epoch, timezone.utc).isoformat(),
            "epoch": epoch,
        }
        try:
            cache.set(_key(self.attempt), sample, timeout=SAMPLE_TTL)
            self._retry_at = 0.0
        except RedisError as exc:
            # 遥测仅供参考：其故障不能否定一次下载。
            if not self._retry_at:
                Log.warning("pip 网络进度采样不可用: {}", type(exc).__name__)
            self._retry_at = time.monotonic() + 10

    def finish(self):
        """收尾：落一次最终样本（速率置零）。"""
        with self._lock:
            self._save(0)
