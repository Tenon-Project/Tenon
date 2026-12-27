"""锁获取——基于 Redis 的分布式锁实现。"""
from __future__ import annotations

import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from typing import Iterator

from django.core.cache import cache


@dataclass(frozen=True)
class LockSpec:
    """锁规格：键名、TTL 与持有者标识。"""

    key: str
    ttl_seconds: int
    owner: str


class LockAcquisitionError(Exception):
    """锁获取失败。"""


class RedisLock:
    """基于 Redis 的分布式锁，支持 TTL 和 owner 标识。"""

    def __init__(self, spec: LockSpec):
        """按锁规格初始化锁实例与 Redis 键。"""
        self.spec = spec
        self._key = f"sm:lock:{spec.key}"
        self._owner = spec.owner

    def acquire(self, blocking: bool = True, timeout: float = 10.0) -> bool:
        """获取锁。

        Args:
            blocking: 是否阻塞等待
            timeout: 最大等待秒数（仅 blocking=True 时生效）
        """
        deadline = time.monotonic() + timeout if blocking else 0
        while True:
            if cache.add(self._key, self._owner, timeout=self.spec.ttl_seconds):
                return True
            if not blocking:
                return False
            if time.monotonic() >= deadline:
                return False
            time.sleep(0.05)

    def release(self) -> bool:
        """释放锁（仅 owner 一致时）。"""
        current = cache.get(self._key)
        if current == self._owner:
            cache.delete(self._key)
            return True
        return False

    def refresh(self) -> bool:
        """续期 TTL。"""
        current = cache.get(self._key)
        if current == self._owner:
            cache.set(self._key, self._owner, timeout=self.spec.ttl_seconds)
            return True
        return False

    def is_held(self) -> bool:
        """判断锁当前是否被任意持有者持有。"""
        return cache.get(self._key) is not None

    @property
    def is_mine(self) -> bool:
        """判断锁当前是否由本实例持有。"""
        return cache.get(self._key) == self._owner


@contextmanager
def distributed_lock(
    key: str,
    ttl_seconds: int = 30,
    owner: str | None = None,
    blocking: bool = True,
    timeout: float = 10.0,
) -> Iterator[RedisLock]:
    """上下文管理器：自动获取和释放分布式锁。

    用法：
        with distributed_lock("node:command:abc123") as lock:
            ...
    """
    spec = LockSpec(
        key=key,
        ttl_seconds=ttl_seconds,
        owner=owner or str(uuid.uuid4()),
    )
    lock = RedisLock(spec)
    acquired = lock.acquire(blocking=blocking, timeout=timeout)
    if not acquired:
        raise LockAcquisitionError(f"Failed to acquire lock '{key}' within {timeout}s")
    try:
        yield lock
    finally:
        lock.release()
