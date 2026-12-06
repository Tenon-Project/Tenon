"""性能背压执行层 — 将常量约束转化为运行时检查。

提供：
- BackpressureEnforcer：节点命令背压检查（per-node pending limit）
- check_node_pending：检查节点待处理命令数是否超限
- HttpTimingMiddleware：HTTP 请求耗时记录与预算检查
"""
from __future__ import annotations

import time

from django.core.cache import cache

from src.apps.performance.backpressure import (
    PER_NODE_PENDING_LIMIT,
    WS_OUTBOUND_QUEUE_LIMIT,
)
from src.apps.performance.budgets import HTTP_SINGLE_REQUEST_WARN_MS
from src.util.logger import Log
from src.util.redis_client import get_redis_client

_PENDING_PREFIX = "sm:pending_cmd:"
_PENDING_TTL = 300  # 5 分钟自动过期（防止泄漏）


def _pending_key(node_uuid: str) -> str:
    return f"{_PENDING_PREFIX}{node_uuid}"


def _is_static_asset_request(path: str) -> bool:
    clean_path = str(path or "")
    if clean_path.startswith(("/static/", "/media/")):
        return True
    parts = clean_path.split("/", 5)
    return (
        len(parts) >= 5
        and parts[1] == "api"
        and parts[2] == "plugins"
        and bool(parts[3])
        and parts[4] == "static"
    )


class BackpressureEnforcer:
    """节点命令背压执行器。

    在发送命令前检查目标节点的待处理命令数，
    超过 PER_NODE_PENDING_LIMIT 时拒绝发送以防止节点过载。
    """

    # 用 Lua 脚本把 check 与 increment 合并成一次原子操作，避免并发下的 TOCTOU 超发
    _TRY_ACQUIRE_LUA = """
local current = tonumber(redis.call('GET', KEYS[1]) or '0')
if current >= tonumber(ARGV[1]) then
    return -1
end
redis.call('INCR', KEYS[1])
redis.call('EXPIRE', KEYS[1], ARGV[2])
return current + 1
"""

    @staticmethod
    def check_node_pending(node_uuid: str) -> bool:
        """只读检查节点是否仍可接受新命令（不递增计数）。

        注：仅用于监控/日志；发送前请使用 try_acquire() 进行原子检查+递增。
        """
        try:
            key = _pending_key(node_uuid)
            current = cache.get(key, 0)
            if isinstance(current, str):
                current = int(current)
            if current >= PER_NODE_PENDING_LIMIT:
                Log.warning(
                    f"[Backpressure] 节点 {node_uuid} 待处理命令数 {current} "
                    f"已达上限 {PER_NODE_PENDING_LIMIT}"
                )
                return False
            return True
        except Exception as e:
            Log.warning(f"[Backpressure] 检查失败，降级放行: {e}")
            return True

    @staticmethod
    def try_acquire(node_uuid: str) -> bool:
        """原子地检查并递增待处理计数，超限则不递增。

        使用 Redis Lua 脚本保证 GET + 比较 + INCR 在同一原子操作中完成，
        消除 check-then-act TOCTOU 竞态。

        Returns:
            True 表示已获取许可（计数已递增），False 表示已达上限
        """
        try:
            key = _pending_key(node_uuid)
            redis = get_redis_client(key=key, write=True)
            result = redis.eval(
                BackpressureEnforcer._TRY_ACQUIRE_LUA,
                1, key,
                PER_NODE_PENDING_LIMIT, _PENDING_TTL,
            )
            if result == -1:
                Log.warning(
                    f"[Backpressure] 节点 {node_uuid} 待处理命令已达上限 "
                    f"{PER_NODE_PENDING_LIMIT}，拒绝发送"
                )
                return False
            return True
        except Exception as e:
            Log.warning(f"[Backpressure] try_acquire 失败，降级放行: {e}")
            return True  # Redis 异常时降级放行

    @staticmethod
    def increment_pending(node_uuid: str) -> None:
        """发送命令后递增节点的待处理计数。"""
        try:
            key = _pending_key(node_uuid)
            redis = get_redis_client(key=key, write=True)
            pipe = redis.pipeline()
            pipe.incr(key)
            pipe.expire(key, _PENDING_TTL)
            pipe.execute()
        except Exception as e:
            Log.warning(f"[Backpressure] 递增待处理计数失败: {e}")

    @staticmethod
    def decrement_pending(node_uuid: str) -> None:
        """收到响应后递减节点的待处理计数。"""
        try:
            key = _pending_key(node_uuid)
            redis = get_redis_client(key=key, write=True)
            current = redis.decr(key)
            if current <= 0:
                redis.delete(key)
        except Exception as e:
            Log.warning(f"[Backpressure] 递减待处理计数失败: {e}")

    @staticmethod
    def get_pending_count(node_uuid: str) -> int:
        """获取节点当前待处理命令数。"""
        try:
            key = _pending_key(node_uuid)
            val = cache.get(key, 0)
            return int(val) if val else 0
        except Exception:
            return 0


class HttpTimingMiddleware:
    """记录 HTTP 请求耗时并检查预算。

    不阻断请求，仅在超预算时输出警告日志，用于后续性能分析。
    """

    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        start = time.monotonic()
        response = self.get_response(request)
        elapsed_ms = (time.monotonic() - start) * 1000

        if (
            elapsed_ms > HTTP_SINGLE_REQUEST_WARN_MS
            and request.method == "GET"
            and not _is_static_asset_request(request.path)
        ):
            Log.warning(
                f"[PerfBudget] GET {request.path} 耗时 {elapsed_ms:.1f}ms "
                f"超出单请求异常阈值 {HTTP_SINGLE_REQUEST_WARN_MS}ms"
            )
        return response
