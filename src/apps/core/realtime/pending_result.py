"""PendingResultStore — 异步命令结果等待与 Redis Stream 竞速。

提供进程内 Future + Redis 缓存双通道结果传递。
进程内 Future 与跨进程 Redis Stream 同时等待，任一路径先到即返回。
"""
from __future__ import annotations

import asyncio
import json
import time
import uuid

from django.core.cache import cache

from src.util.logger import Log
from src.util.redis_client import get_redis_client

CACHE_PREFIX_PENDING_RESULT = "sm:pending_result:"
STREAM_PREFIX = "sm:command_stream:"

DEFAULT_RESULT_TTL = 300  # 结果缓存 5 分钟
DEFAULT_WAIT_TIMEOUT = 30.0  # 默认等待超时 30 秒
# ``asyncio.to_thread`` 的取消不会终止已经进入 xread 的工作线程。保持短阻塞
# 窗口可让 Future 先完成时，底层线程在有界时间内归还给共享 executor。
STREAM_BLOCK_TIMEOUT = 250  # Redis Stream 单次阻塞上限（毫秒）


class PendingResultStore:
    """进程内 Future + Redis 缓存双通道结果存储。

    - 同进程：Future 直接 resolve，零延迟。
    - 跨进程：Redis Stream 阻塞读取立即取得 Daphne 写入的结果。
    """

    MAX_FUTURES = 10000
    CLEANUP_INTERVAL = 60  # 秒

    def __init__(self):
        """初始化进程内 Future 登记表与清理时间戳。"""
        self._futures: dict[str, tuple[asyncio.Future, float]] = {}
        self._last_cleanup: float = time.monotonic()

    def _cleanup_if_needed(self) -> None:
        """清理过期的 Future，避免内存泄漏。"""
        now = time.monotonic()
        if now - self._last_cleanup < self.CLEANUP_INTERVAL:
            return
        self._last_cleanup = now
        expired_keys = [
            rid for rid, (_, deadline) in self._futures.items()
            if deadline < now
        ]
        for rid in expired_keys:
            fut, _ = self._futures.pop(rid, (None, None))
            if fut and not fut.done():
                fut.cancel()
        if expired_keys:
            Log.debug(f"[PendingResultStore] 清理 {len(expired_keys)} 个过期 Future")

    def create_future(self, request_id: str) -> asyncio.Future:
        """创建一个等待结果的 Future。必须在 async 上下文中调用。"""
        self._cleanup_if_needed()
        if len(self._futures) >= self.MAX_FUTURES:
            raise RuntimeError(f"PendingResultStore 已达上限 {self.MAX_FUTURES}")
        loop = asyncio.get_running_loop()
        fut = loop.create_future()
        # deadline 用于清理：比默认超时多 60 秒，留足余量
        deadline = time.monotonic() + DEFAULT_WAIT_TIMEOUT + 60
        self._futures[request_id] = (fut, deadline)
        return fut

    def resolve(self, request_id: str, result: dict) -> None:
        """写入 Redis 缓存 + 尝试 resolve 进程内 Future。"""
        cache_key = f"{CACHE_PREFIX_PENDING_RESULT}{request_id}"
        try:
            cache.set(cache_key, json.dumps(result), timeout=DEFAULT_RESULT_TTL)
        except Exception as e:
            Log.warning(f"[PendingResultStore] Redis 写入失败: {e}")

        # 同时写入 Redis Stream（供降级等待方消费）
        stream_key = f"{STREAM_PREFIX}{request_id}"
        try:
            _redis_stream_client(stream_key, write=True).xadd(
                stream_key,
                {"data": json.dumps(result)},
                maxlen=10,
            )
        except Exception as e:
            Log.warning(f"[PendingResultStore] Redis Stream 写入失败: {e}")

        entry = self._futures.pop(request_id, None)
        if entry is not None:
            fut, _ = entry
            if not fut.done():
                fut.get_loop().call_soon_threadsafe(fut.set_result, result)

    def discard(self, request_id: str) -> None:
        """释放一个尚未消费的进程内等待者。

        节点命令在 pending future 建立后仍可能被背压或传输层拒绝；这时
        调用方不会进入 ``wait``，必须显式移除 future，避免直到周期清理
        才释放。重复调用是幂等的。
        """
        entry = self._futures.pop(str(request_id), None)
        if entry is None:
            return
        future, _ = entry
        if not future.done():
            future.cancel()

    async def wait(
        self,
        request_id: str,
        future: asyncio.Future,
        timeout: float = DEFAULT_WAIT_TIMEOUT,
    ) -> dict:
        """并发等待进程内 Future 与跨进程 Redis Stream。"""
        stream_task = asyncio.create_task(
            _wait_stream_event(request_id, timeout=timeout)
        )
        waiters: set[asyncio.Future] = {future, stream_task}
        deadline = time.monotonic() + timeout
        last_error: Exception | None = None
        try:
            while waiters:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    break
                done, _ = await asyncio.wait(
                    waiters,
                    timeout=remaining,
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if not done:
                    break

                # 同时完成时优先使用进程内结果；两条通道承载同一事实，
                # 但 Future 不经过 JSON/Redis 序列化，信息最完整。
                ordered = (future, stream_task)
                for waiter in ordered:
                    if waiter not in done:
                        continue
                    waiters.discard(waiter)
                    if waiter.cancelled():
                        continue
                    try:
                        return waiter.result()
                    except Exception as exc:
                        last_error = exc
                        Log.warning(
                            "[PendingResultStore] 结果通道失败，继续等待另一通道: "
                            f"request_id={request_id} error={type(exc).__name__}"
                        )

            if last_error is not None and not isinstance(
                last_error,
                asyncio.TimeoutError,
            ):
                raise last_error
            raise asyncio.TimeoutError(f"等待命令结果超时: {request_id}")
        finally:
            if not stream_task.done():
                stream_task.cancel()
            # 显式回收竞速输家的 Task，既消费潜在异常，也避免事件循环关闭时
            # 留下 pending-task 警告；底层 xread 线程仍由短阻塞上限兜底归还。
            await asyncio.gather(stream_task, return_exceptions=True)
            # 同进程 resolve 会先 pop；跨进程 Stream/缓存和超时则由等待方
            # 在这里收口，避免 pending future 滞留到周期清理。
            self.discard(request_id)


async def _wait_stream_event(request_id: str, timeout: float = DEFAULT_WAIT_TIMEOUT) -> dict:
    """在线程中阻塞读取 Redis Stream，避免卡住 asyncio 事件循环。"""
    stream_key = f"{STREAM_PREFIX}{request_id}"
    deadline = time.monotonic() + timeout
    cache_key = f"{CACHE_PREFIX_PENDING_RESULT}{request_id}"

    try:
        cached = await asyncio.to_thread(cache.get, cache_key)
        if cached:
            return json.loads(cached) if isinstance(cached, str) else cached
    except Exception as exc:
        Log.warning(f"[PendingResultStore] 读取缓存结果失败 request_id={request_id}: {exc}")

    try:
        client = _redis_stream_client(stream_key, write=False)
    except Exception as e:
        Log.warning(f"[PendingResultStore] Redis Stream 不可用: {e}")
        raise asyncio.TimeoutError(f"Redis Stream 不可用: {request_id}")

    last_stream_id: str | bytes = "0"
    while time.monotonic() < deadline:
        remaining_ms = int((deadline - time.monotonic()) * 1000)
        if remaining_ms <= 0:
            break
        block_ms = min(remaining_ms, STREAM_BLOCK_TIMEOUT)
        try:
            result = await asyncio.to_thread(
                client.xread,
                {stream_key: last_stream_id},
                count=1,
                block=block_ms,
            )
            if result:
                # result: [(stream_key, [(msg_id, {data: ...})])]
                _, messages = result[0]
                message_id, fields = messages[0]
                last_stream_id = message_id
                data = fields.get(b"data") or fields.get("data")
                if data:
                    try:
                        return json.loads(data)
                    except (TypeError, json.JSONDecodeError) as exc:
                        Log.warning(
                            "[PendingResultStore] 忽略损坏的 Stream 结果: "
                            f"request_id={request_id} error={type(exc).__name__}"
                        )
            # resolve() 先写缓存再写 Stream。若 Stream 写入失败或只出现了
            # 无关/损坏事件，仍能在下一短窗口从缓存恢复，而不是等满总超时。
            cached = await asyncio.to_thread(cache.get, cache_key)
            if cached:
                return json.loads(cached) if isinstance(cached, str) else cached
        except Exception as e:
            Log.warning(f"[PendingResultStore] Redis Stream 读取异常: {e}")
            # 降级：直接从缓存读取一次，不做 sleep 轮询。
            try:
                cached = await asyncio.to_thread(cache.get, cache_key)
                if cached:
                    return json.loads(cached) if isinstance(cached, str) else cached
            except Exception as cache_exc:
                Log.warning(f"[PendingResultStore] Redis Stream 失败后读取缓存降级也失败 request_id={request_id}: {cache_exc}")
            raise asyncio.TimeoutError(f"Redis Stream 读取失败: {request_id}")

    raise asyncio.TimeoutError(f"Redis Stream 等待超时: {request_id}")


def _redis_stream_client(stream_key: str, *, write: bool):
    """通过统一 Redis 适配器获取 Stream 客户端，避免绑定具体 cache backend。"""
    return get_redis_client(key=stream_key, write=write)


pending_result_store = PendingResultStore()
