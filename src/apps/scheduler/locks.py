"""调度器单实例分布式锁。

基于 Redis 的建议锁，防止多实例重复执行调度任务。
"""
from __future__ import annotations

import json
import uuid
from contextlib import contextmanager
from typing import Iterator

from django.core.cache import cache
from src.util.cache_keys import CACHE_PREFIX_SCHEDULER_JOB_SNAPSHOT, CACHE_TTL_SCHEDULER_JOB_SNAPSHOT
from src.util.logger import Log
from src.util.redis_client import get_redis_client

LOCK_PREFIX = "sm:scheduler:lock:"
LOCK_TTL_SECONDS = 120


class SchedulerLock:
    """基于 Redis 的调度器单实例锁。"""

    def __init__(self, lock_name: str, ttl: int = LOCK_TTL_SECONDS):
        """初始化名为 ``lock_name``、有效期 ``ttl`` 秒的单实例锁。

        Redis 键为 ``LOCK_PREFIX + lock_name``，并为每个实例生成随机持有者 ID，
        便于区分自身残留锁与其他进程持有的锁。

        Args:
            lock_name: 追加在 ``LOCK_PREFIX`` 后的逻辑锁名称。
            ttl: 锁过期时间（秒）。
        """
        self.lock_name = lock_name
        self.ttl = ttl
        self._key = f"{LOCK_PREFIX}{lock_name}"
        self._owner = str(uuid.uuid4())

    def acquire(self) -> bool:
        """尝试原子获取单实例锁。

        Returns:
            bool: 成功获取锁时返回 ``True``，否则返回 ``False``。
        """
        client = self._redis_client()
        if client is None:
            Log.warning(f"SchedulerLock[{self.lock_name}]: 无法获取锁，Redis 客户端不可用")
            return False
        try:
            return bool(client.set(self._key, self._owner, nx=True, ex=self.ttl))
        except Exception as exc:
            Log.warning(f"SchedulerLock[{self.lock_name}]: 获取锁时异常: {exc}")
            return False

    @property
    def owner(self) -> str:
        """返回本锁实例生成的唯一持有者标识。

        Returns:
            str: UUID 持有者标识字符串。
        """
        return self._owner

    def current_owner(self) -> str:
        """读取 Redis 中当前锁持有者标识以辅助排障。

        用于区分自身进程遗留的锁与其他调度器实例持有的锁。

        Returns:
            str: 当前持有者标识；Redis 不可用或锁不存在时返回空字符串。
        """
        client = self._redis_client()
        if client is None:
            return ""
        try:
            value = client.get(self._key)
        except Exception:
            return ""
        if isinstance(value, bytes):
            return value.decode("utf-8", errors="replace")
        return str(value or "")

    @staticmethod
    def _redis_client():
        """返回可写的 Redis 客户端；不可用时返回 ``None``。

        Returns:
            Redis | None: 可写 Redis 客户端实例，异常时返回 ``None``。
        """
        try:
            return get_redis_client(write=True)
        except Exception:
            return None

    def release(self) -> bool:
        """仅在当前仍由本实例持有时释放锁。

        Returns:
            bool: 成功删除锁键时返回 ``True``，否则返回 ``False``。
        """
        client = self._redis_client()
        if client is None:
            Log.warning(f"SchedulerLock[{self.lock_name}]: 无法释放锁，Redis 客户端不可用")
            return False
        script = """
        if redis.call("GET", KEYS[1]) == ARGV[1] then
            return redis.call("DEL", KEYS[1])
        end
        return 0
        """
        try:
            released = bool(client.eval(script, 1, self._key, self._owner))
            if released:
                Log.debug(f"SchedulerLock[{self.lock_name}]: 锁已释放")
            else:
                Log.warning(f"SchedulerLock[{self.lock_name}]: 释放失败，锁可能已被其他实例持有或已过期")
            return released
        except Exception as exc:
            Log.warning(f"SchedulerLock[{self.lock_name}]: 释放锁时异常: {exc}")
            return False

    def refresh(self) -> bool:
        """续期锁 TTL；若锁键意外消失则尝试通过 SET NX 原子夺回。

        Returns:
            bool: 续期或夺回成功返回 ``True``；已被其他实例持有或不可用时返回 ``False``。
        """
        client = self._redis_client()
        if client is None:
            Log.warning(f"SchedulerLock[{self.lock_name}]: 无法续期，Redis 客户端不可用")
            return False

        # Lua 返回码：1=正常续期，2=键消失后经 SET NX 原子夺回，0=已被其他实例持有。
        script = """
        local current = redis.call("GET", KEYS[1])
        if current == ARGV[1] then
            redis.call("EXPIRE", KEYS[1], ARGV[2])
            return 1
        end
        if not current then
            if redis.call("SET", KEYS[1], ARGV[1], "NX", "EX", ARGV[2]) then
                return 2
            end
        end
        return 0
        """
        try:
            result = int(client.eval(script, 1, self._key, self._owner, int(self.ttl)) or 0)
            if result == 2:
                Log.warning(f"SchedulerLock[{self.lock_name}]: 锁键意外消失，已原子重新获取")
            elif result == 0:
                Log.warning(f"SchedulerLock[{self.lock_name}]: 续期失败，锁已被其他实例持有")
            return result > 0
        except Exception as exc:
            Log.warning(f"SchedulerLock[{self.lock_name}]: 续期异常: {exc}")
            return False

    def record_jobs(self, jobs: dict[str, str]) -> None:
        """向 Redis 发布当前锁持有者活跃任务的触发器快照。

        Args:
            jobs: 任务 ID 到人类可读触发器描述的映射。
        """
        client = self._redis_client()
        if client is None:
            return
        try:
            client.set(
                f"{CACHE_PREFIX_SCHEDULER_JOB_SNAPSHOT}{self.lock_name}:{self._owner}",
                json.dumps(jobs), ex=CACHE_TTL_SCHEDULER_JOB_SNAPSHOT,
            )
        except Exception as exc:
            Log.warning(f"SchedulerLock[{self.lock_name}]: 发布任务清单失败: {exc}")

    def current_jobs(self) -> dict[str, str] | None:
        """读取当前锁持有者发布的任务触发器快照。

        Returns:
            dict[str, str] | None: 任务 ID 到触发器字符串的映射；不可用时返回 ``None``。
        """
        owner = self.current_owner()
        client = self._redis_client()
        if not owner or client is None:
            return None
        try:
            raw = client.get(f"{CACHE_PREFIX_SCHEDULER_JOB_SNAPSHOT}{self.lock_name}:{owner}")
            jobs = json.loads(raw) if raw else None
            if isinstance(jobs, dict) and all(isinstance(key, str) and isinstance(value, str) for key, value in jobs.items()):
                return jobs
        except Exception as exc:
            Log.warning(f"SchedulerLock[{self.lock_name}]: 读取任务清单失败: {exc}")
        return None

    @contextmanager
    def hold(self) -> Iterator[bool]:
        """获取锁、产出持锁状态并在退出时自动释放的上下文管理器。

        Yields:
            bool: 成功获取锁时产出 ``True``，否则产出 ``False``。
        """
        acquired = self.acquire()
        try:
            yield acquired
        finally:
            if acquired:
                self.release()


class JobLock:
    """防止同一调度任务并发执行的单任务幂等锁。"""

    def __init__(self, job_id: str, ttl: int = 300):
        """初始化针对单个任务 ID 的幂等锁。

        Args:
            job_id: 调度任务标识。
            ttl: 锁过期时间（秒）。
        """
        self.job_id = str(job_id)
        self._key = f"{LOCK_PREFIX}job:{job_id}"
        self._ttl = ttl
        self._owner = str(uuid.uuid4())

    def is_locked(self) -> bool:
        """返回该任务锁当前是否处于持有状态。

        Returns:
            bool: Redis 或 Django 缓存中存在锁键时返回 ``True``。
        """
        client = SchedulerLock._redis_client()
        if client is not None:
            try:
                return bool(client.exists(self._key))
            except Exception as exc:
                Log.warning(f"JobLock[{self.job_id}]: 查询锁状态异常: {exc}")
                return False
        return cache.get(self._key) is not None

    def acquire(self) -> bool:
        """尝试原子获取单任务锁。

        Returns:
            bool: 获取成功时返回 ``True``，否则返回 ``False``。
        """
        client = SchedulerLock._redis_client()
        if client is not None:
            try:
                return bool(client.set(self._key, self._owner, nx=True, ex=self._ttl))
            except Exception as exc:
                Log.warning(f"JobLock[{self.job_id}]: 原子获取异常: {exc}")
                return False
        return cache.add(self._key, self._owner, timeout=self._ttl)

    def release(self) -> bool:
        """仅在仍由本实例持有时释放任务锁。

        Returns:
            bool: 成功释放时返回 ``True``，否则返回 ``False``。
        """
        client = SchedulerLock._redis_client()
        if client is not None:
            script = """
            if redis.call("GET", KEYS[1]) == ARGV[1] then
                return redis.call("DEL", KEYS[1])
            end
            return 0
            """
            try:
                released = bool(client.eval(script, 1, self._key, self._owner))
                if not released:
                    Log.warning(f"JobLock[{self.job_id}]: 释放失败，锁可能已被其他实例持有或已过期")
                return released
            except Exception as exc:
                Log.warning(f"JobLock[{self.job_id}]: Redis 原子释放异常，降级为 owner 比对: {exc}")

        current_owner = cache.get(self._key)
        if current_owner != self._owner:
            Log.warning(f"JobLock[{self.job_id}]: 释放失败，owner 不匹配或锁已过期")
            return False
        cache.delete(self._key)
        return True

    @contextmanager
    def guard(self) -> Iterator[bool]:
        """守卫单次任务执行的上下文管理器。

        Yields:
            bool: 允许执行任务时产出 ``True``，否则产出 ``False``。
        """
        can_run = self.acquire()
        try:
            yield can_run
        finally:
            if can_run:
                self.release()
