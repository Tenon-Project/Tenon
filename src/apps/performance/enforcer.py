"""性能背压执行层 — 将常量约束转化为运行时检查。

提供：
- BackpressureEnforcer：节点命令背压检查（per-node pending limit）。
- check_node_pending：检查节点待处理命令数是否超限。
- HttpTimingMiddleware：HTTP 请求耗时记录与预算检查。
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
_PENDING_TTL = 300  # 5 分钟自动过期，防止键泄漏。


def _pending_key(node_uuid: str) -> str:
    """构建保存节点待处理命令计数的 Redis 键。

    Args:
        node_uuid: 目标节点 UUID。

    Returns:
        格式化后的待处理命令计数键。
    """
    return f"{_PENDING_PREFIX}{node_uuid}"


def _is_static_asset_request(path: str) -> bool:
    """判断 HTTP 请求路径是否指向静态资源或媒体文件。

    Args:
        path: 请求 URL 路径。

    Returns:
        命中 ``/static/``、``/media/`` 或插件静态资源路径时返回 True。
    """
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

    在发送命令前检查目标节点的待处理命令数，超过 ``PER_NODE_PENDING_LIMIT`` 时
    拒绝发送以防止节点过载。
    """

    # 用 Lua 脚本把 check 与 increment 合并成原子操作，避免并发下的 TOCTOU 超发。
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

        注：仅用于监控与日志；发送前请使用 ``try_acquire()`` 执行原子检查并递增。

        Args:
            node_uuid: 目标节点 UUID。

        Returns:
            低于待处理上限（或检查异常降级）时返回 True，否则返回 False。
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
        """原子地检查并递增待处理命令计数，超限时拒绝递增。

        使用 Redis Lua 脚本保证 GET、比较与 INCR 在同一原子操作内完成，
        消除 check-then-act TOCTOU 竞态。

        Args:
            node_uuid: 目标节点 UUID。

        Returns:
            已获取许可（计数已递增）或 Redis 异常降级放行时返回 True；达到上限时返回 False。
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
            return True  # Redis 异常时降级放行。

    @staticmethod
    def increment_pending(node_uuid: str) -> None:
        """发送命令后递增节点的待处理命令计数。

        Args:
            node_uuid: 目标节点 UUID。
        """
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
        """收到响应后递减节点的待处理命令计数。

        Args:
            node_uuid: 目标节点 UUID。
        """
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
        """返回节点当前的待处理命令数。

        Args:
            node_uuid: 目标节点 UUID。

        Returns:
            当前待处理计数；未设置或读取失败时返回 0。
        """
        try:
            key = _pending_key(node_uuid)
            val = cache.get(key, 0)
            return int(val) if val else 0
        except Exception:
            return 0


class HttpTimingMiddleware:
    """记录 HTTP 请求耗时并检查单请求预算。

    不阻断请求，仅在 GET 请求超出耗时预算时输出告警日志，用于后续性能分析。
    """

    def __init__(self, get_response):
        """使用下游请求处理器初始化中间件。

        Args:
            get_response: 下游 Django 中间件或视图可调用对象。
        """
        self.get_response = get_response

    def __call__(self, request):
        """统计请求耗时，并在 GET 请求超预算时输出告警日志。

        Args:
            request: 传入的 Django HTTP 请求。

        Returns:
            ``get_response`` 返回的 HTTP 响应。
        """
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
