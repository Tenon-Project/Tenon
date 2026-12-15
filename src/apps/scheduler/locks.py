"""Scheduler single-instance lock — Redis advisory lock 防止多实例重复调度。"""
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
        self.lock_name = lock_name
        self.ttl = ttl
        self._key = f"{LOCK_PREFIX}{lock_name}"
        self._owner = str(uuid.uuid4())

    def acquire(self) -> bool:
        """尝试获取锁，成功返回 True。"""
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
        """本实例的持有者标识（每次实例化生成）。"""
        return self._owner

    def current_owner(self) -> str:
        """读取锁当前持有者标识，用于排查「谁占着锁」。

        抢锁失败时若只知道「另一实例持有」，无法判断是自己上次未释放的残留
        还是另一个进程。返回 Redis 里实际写入的 owner 让两者可区分。

        Returns:
            持有者标识；Redis 不可用或锁不存在时返回空串。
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
        try:
            return get_redis_client(write=True)
        except Exception:
            return None

    def release(self) -> bool:
        """释放锁（仅当自己持有时）。"""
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
        """续期锁 TTL。"""
        client = self._redis_client()
        if client is None:
            Log.warning(f"SchedulerLock[{self.lock_name}]: 无法续期，Redis 客户端不可用")
            return False

        # 返回 1=正常续期；2=键已消失（被清空/过期）且 SET NX 原子重新夺回；0=已被其他实例持有。
        # 键消失不代表有别的实例接管：NX 夺回保证不会出现双持锁，避免调度器因 Redis 键被误清而自停。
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
        """上下文管理器：获取锁 → 执行 → 释放。yield True 表示持锁。"""
        acquired = self.acquire()
        try:
            yield acquired
        finally:
            if acquired:
                self.release()


class JobLock:
    """单个 Job 的幂等锁，防止同一 job 被并发执行。"""

    def __init__(self, job_id: str, ttl: int = 300):
        self.job_id = str(job_id)
        self._key = f"{LOCK_PREFIX}job:{job_id}"
        self._ttl = ttl
        self._owner = str(uuid.uuid4())

    def is_locked(self) -> bool:
        client = SchedulerLock._redis_client()
        if client is not None:
            try:
                return bool(client.exists(self._key))
            except Exception as exc:
                Log.warning(f"JobLock[{self.job_id}]: 查询锁状态异常: {exc}")
                return False
        return cache.get(self._key) is not None

    def acquire(self) -> bool:
        client = SchedulerLock._redis_client()
        if client is not None:
            try:
                return bool(client.set(self._key, self._owner, nx=True, ex=self._ttl))
            except Exception as exc:
                Log.warning(f"JobLock[{self.job_id}]: 原子获取异常: {exc}")
                return False
        return cache.add(self._key, self._owner, timeout=self._ttl)

    def release(self) -> bool:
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
        """yield True 表示可以执行。"""
        can_run = self.acquire()
        try:
            yield can_run
        finally:
            if can_run:
                self.release()
