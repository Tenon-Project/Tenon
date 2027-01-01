"""ASGI 分级并发准入控制与全链路请求计时包装层。

分级模型（在进程总并发预算内）：
- ``base``：模块 manifest 声明的基础面板只读操作，享有保留名额，过载时优先保证面板可用。
- ``standard``：普通只读 API，使用读共享池。
- ``heavy``：模块/插件显式声明的重查询，独立并发上限 + 公平防饥饿调度（保证持续获得执行机会）。
- ``write``：独立写队列，不自动重试，与读车道完全隔离。
- ``plugin_static``：插件静态资源独立有界并发上限，不占数据库 API 读写名额，但防止静态风暴。
"""
from __future__ import annotations

import asyncio
import json
import math
import os
import time
import uuid
from collections import deque
from dataclasses import dataclass
from typing import Callable
from weakref import WeakKeyDictionary

from src.apps.performance.diagnostics import (
    RequestTimingTrace,
    bind_request_trace,
    get_diagnostics_engine,
    sanitize_diag_path,
)
from src.apps.performance.route_classification import (
    classify_http_request,
    is_plugin_static_path,
)


def _extract_header(scope: dict, target: bytes) -> str:
    for key, value in scope.get("headers") or ():
        if key.lower() == target:
            return value.decode("latin1", errors="ignore").strip()
    return ""


def _ingress_secret() -> str:
    """启动时读取入口密钥，避免请求内文件访问。"""
    from src.apps.core.http.trusted_ingress import read_trusted_ingress_secret

    path = os.getenv("TRUSTED_INGRESS_SECRET_FILE", "")
    return read_trusted_ingress_secret(path) if path else ""


def _resolve_asgi_request_id(scope: dict, secret: str = "") -> str:
    """仅复用经验证的反向代理请求标识。"""
    from src.apps.core.http.trusted_ingress import verify_trusted_ingress_token

    token = _extract_header(scope, b"x-sm-trusted-ingress-token")
    upstream = _extract_header(scope, b"x-request-id")
    if (token.isascii() and verify_trusted_ingress_token(secret, token)
            and upstream.isascii() and 0 < len(upstream) <= 64
            and all(c.isalnum() or c in "-_." for c in upstream)):
        return upstream
    return uuid.uuid4().hex


@dataclass
class _AcquireOutcome:
    granted: bool
    reason: str = ""  # "" | "queue_full" | "queue_timeout"
    queue_ms: float = 0.0
    active: int = 0
    waiting: int = 0
    token: str = ""  # 归还槽位时区分来源（如 base_reserved vs shared）


class _Lane:
    """单车道有界并发 + FIFO 排队 + 超时/取消安全释放（供 write 与 plugin_static 使用）。"""

    def __init__(self, active: int, pending: int, timeout: float):
        self.capacity = active
        self.pending = pending
        self.timeout = timeout
        self.active = 0
        self._waiters: deque[asyncio.Future[bool]] = deque()

    @property
    def waiting(self) -> int:
        return len(self._waiters)

    async def acquire(self) -> _AcquireOutcome:
        started = time.monotonic()
        if self.active < self.capacity:
            self.active += 1
            return _AcquireOutcome(True, "", 0.0, self.active, self.waiting, "lane")
        if len(self._waiters) >= self.pending:
            return _AcquireOutcome(False, "queue_full", 0.0, self.active, self.waiting)

        loop = asyncio.get_running_loop()
        waiter: asyncio.Future[bool] = loop.create_future()
        self._waiters.append(waiter)
        try:
            async with asyncio.timeout(self.timeout):
                await waiter
            queue_ms = (time.monotonic() - started) * 1000.0
            return _AcquireOutcome(True, "", queue_ms, self.active, self.waiting, "lane")
        except TimeoutError:
            self._cancel_waiter(waiter)
            queue_ms = (time.monotonic() - started) * 1000.0
            return _AcquireOutcome(False, "queue_timeout", queue_ms, self.active, self.waiting)
        except asyncio.CancelledError:
            self._cancel_waiter(waiter)
            raise

    def _cancel_waiter(self, waiter: asyncio.Future[bool]) -> None:
        if waiter.done() and not waiter.cancelled() and waiter.result() is True:
            # 槽位已在超时/取消瞬间转交给本 waiter，立即归还或转交下一位，避免泄漏。
            self.release()
            return
        try:
            self._waiters.remove(waiter)
        except ValueError:
            pass

    def release(self) -> None:
        while self._waiters:
            nxt = self._waiters.popleft()
            if not nxt.done():
                nxt.set_result(True)
                return
        self.active = max(0, self.active - 1)


class _TieredReadScheduler:
    """读车道分级调度器：base 保留名额 + standard 共享池 + heavy 上限与防饥饿公平调度。"""

    def __init__(
        self,
        *,
        total_read_slots: int,
        base_reserved: int,
        heavy_cap: int,
        pending: int,
        timeout: float,
        heavy_fair_interval: int = 3,
    ):
        # 保证共享读池至少有 1 个槽位；当 total_read_slots 较小（如测试传 1）时自动缩减保留名额。
        self.total_read_slots = total_read_slots
        self.base_reserved = min(max(0, base_reserved), max(0, total_read_slots - 1))
        self.shared_capacity = max(1, total_read_slots - self.base_reserved)
        self.heavy_cap = min(max(1, heavy_cap), self.shared_capacity)
        self.pending = pending
        self.timeout = timeout
        self.heavy_fair_interval = max(1, heavy_fair_interval)

        self.shared_active = 0
        self.base_reserved_active = 0
        self.heavy_active = 0
        self.consecutive_non_heavy = 0

        self._base_waiters: deque[asyncio.Future[str]] = deque()
        self._standard_waiters: deque[asyncio.Future[str]] = deque()
        self._heavy_waiters: deque[asyncio.Future[str]] = deque()

    @property
    def active(self) -> int:
        return self.shared_active + self.base_reserved_active

    @property
    def waiting(self) -> int:
        return len(self._base_waiters) + len(self._standard_waiters) + len(self._heavy_waiters)

    def _queue_for(self, tier: str) -> deque[asyncio.Future[str]]:
        if tier == "base":
            return self._base_waiters
        if tier == "heavy":
            return self._heavy_waiters
        return self._standard_waiters

    def _try_acquire_now(self, tier: str) -> str | None:
        if tier == "base":
            # 基础请求优先占用共享池（若无 heavy 饥饿等待），否则使用专属保留池。
            if self.shared_active < self.shared_capacity:
                self.shared_active += 1
                self.consecutive_non_heavy += 1
                return "shared"
            if self.base_reserved_active < self.base_reserved:
                self.base_reserved_active += 1
                return "base_reserved"
            return None

        if tier == "heavy":
            if self.shared_active < self.shared_capacity and self.heavy_active < self.heavy_cap:
                self.shared_active += 1
                self.heavy_active += 1
                self.consecutive_non_heavy = 0
                return "heavy"
            return None

        # standard：如果 heavy 正在等待且已触发公平阈值，让步给 heavy 防止饥饿。
        if self.shared_active < self.shared_capacity:
            if (
                self._heavy_waiters
                and self.heavy_active < self.heavy_cap
                and self.consecutive_non_heavy >= self.heavy_fair_interval
            ):
                return None
            self.shared_active += 1
            self.consecutive_non_heavy += 1
            return "shared"
        return None

    async def acquire(self, tier: str) -> _AcquireOutcome:
        started = time.monotonic()
        token = self._try_acquire_now(tier)
        if token is not None:
            return _AcquireOutcome(True, "", 0.0, self.active, self.waiting, token)

        waiters = self._queue_for(tier)
        if len(waiters) >= self.pending:
            return _AcquireOutcome(False, "queue_full", 0.0, self.active, self.waiting)

        loop = asyncio.get_running_loop()
        waiter: asyncio.Future[str] = loop.create_future()
        waiters.append(waiter)
        try:
            async with asyncio.timeout(self.timeout):
                granted_token = await waiter
            queue_ms = (time.monotonic() - started) * 1000.0
            return _AcquireOutcome(True, "", queue_ms, self.active, self.waiting, granted_token)
        except TimeoutError:
            self._cancel_waiter(waiters, waiter)
            queue_ms = (time.monotonic() - started) * 1000.0
            return _AcquireOutcome(False, "queue_timeout", queue_ms, self.active, self.waiting)
        except asyncio.CancelledError:
            self._cancel_waiter(waiters, waiter)
            raise

    def _cancel_waiter(self, waiters: deque[asyncio.Future[str]], waiter: asyncio.Future[str]) -> None:
        if waiter.done() and not waiter.cancelled():
            self.release(waiter.result())
            return
        try:
            waiters.remove(waiter)
        except ValueError:
            pass

    @staticmethod
    def _pop_live(waiters: deque[asyncio.Future[str]]) -> asyncio.Future[str] | None:
        while waiters:
            item = waiters.popleft()
            if not item.done():
                return item
        return None

    def release(self, token: str) -> None:
        if token == "base_reserved":
            nxt = self._pop_live(self._base_waiters)
            if nxt is not None:
                nxt.set_result("base_reserved")
                return
            self.base_reserved_active = max(0, self.base_reserved_active - 1)
            return

        if token == "heavy":
            self.heavy_active = max(0, self.heavy_active - 1)

        # 归还一个共享读槽位，按优先级 + 防饥饿策略转交下一位等待者。
        can_run_heavy = self.heavy_active < self.heavy_cap
        prefer_heavy = (
            can_run_heavy
            and bool(self._heavy_waiters)
            and (
                self.consecutive_non_heavy >= self.heavy_fair_interval
                or not (self._standard_waiters or self._base_waiters)
            )
        )
        if prefer_heavy:
            nxt_heavy = self._pop_live(self._heavy_waiters)
            if nxt_heavy is not None:
                self.heavy_active += 1
                self.consecutive_non_heavy = 0
                nxt_heavy.set_result("heavy")
                return

        nxt_base = self._pop_live(self._base_waiters)
        if nxt_base is not None:
            self.consecutive_non_heavy += 1
            nxt_base.set_result("shared")
            return

        nxt_std = self._pop_live(self._standard_waiters)
        if nxt_std is not None:
            self.consecutive_non_heavy += 1
            nxt_std.set_result("shared")
            return

        # 4. standard 为空时再检查 heavy
        if can_run_heavy:
            nxt_heavy = self._pop_live(self._heavy_waiters)
            if nxt_heavy is not None:
                self.heavy_active += 1
                self.consecutive_non_heavy = 0
                nxt_heavy.set_result("heavy")
                return

        self.shared_active = max(0, self.shared_active - 1)


class HttpAdmission:
    """分级 HTTP 准入控制：分离读写车道、保留基础名额、重查询防饥饿与插件静态资源限流。"""

    def __init__(
        self,
        app,
        *,
        read_slots: int = 12,
        write_slots: int = 8,
        pending: int = 64,
        timeout: float = 20,
        base_reserved_slots: int = 4,
        heavy_slots: int = 4,
        plugin_static_slots: int = 16,
        heavy_fair_interval: int = 3,
        classifier: Callable[[str, str], str] | None = None,
    ):
        if (
            min(read_slots, write_slots, heavy_slots, plugin_static_slots) < 1
            or base_reserved_slots < 0
            or pending < 0
            or not math.isfinite(timeout)
            or timeout <= 0
            or heavy_fair_interval < 1
        ):
            raise ValueError("invalid HTTP admission settings")
        self.app = app
        self._secret = _ingress_secret()
        self.settings = read_slots, write_slots, pending, timeout
        self.tier_settings = (
            base_reserved_slots,
            heavy_slots,
            plugin_static_slots,
            heavy_fair_interval,
        )
        self._classifier = classifier or classify_http_request
        self._state = WeakKeyDictionary()

    @classmethod
    def from_env(cls, app):
        reads = int(os.getenv("TENON_HTTP_READ_CONCURRENCY", "12"))
        writes = int(os.getenv("TENON_HTTP_WRITE_CONCURRENCY", "8"))
        budget = int(os.getenv("TENON_HTTP_ACTIVE_BUDGET", "20"))
        if reads + writes > budget:
            raise ValueError("HTTP concurrency exceeds per-process active budget")
        base_reserved = int(os.getenv("TENON_HTTP_BASE_RESERVED_SLOTS", "4"))
        heavy = int(os.getenv("TENON_HTTP_HEAVY_CONCURRENCY", "4"))
        plugin_static = int(os.getenv("TENON_HTTP_PLUGIN_STATIC_CONCURRENCY", "16"))
        fair_interval = int(os.getenv("TENON_HTTP_HEAVY_FAIR_INTERVAL", "3"))
        return cls(
            app,
            read_slots=reads,
            write_slots=writes,
            pending=int(os.getenv("TENON_HTTP_PENDING_PER_LANE", "64")),
            timeout=float(os.getenv("TENON_HTTP_QUEUE_TIMEOUT_SECONDS", "20")),
            base_reserved_slots=base_reserved,
            heavy_slots=heavy,
            plugin_static_slots=plugin_static,
            heavy_fair_interval=fair_interval,
        )

    def _loop_state(self) -> tuple[_TieredReadScheduler, _Lane, _Lane]:
        loop = asyncio.get_running_loop()
        state = self._state.get(loop)
        if state is None:
            reads, writes, pending, timeout = self.settings
            base_reserved, heavy, plugin_static, fair_interval = self.tier_settings
            read_sched = _TieredReadScheduler(
                total_read_slots=reads,
                base_reserved=base_reserved,
                heavy_cap=heavy,
                pending=pending,
                timeout=timeout,
                heavy_fair_interval=fair_interval,
            )
            write_lane = _Lane(writes, pending, timeout)
            static_lane = _Lane(plugin_static, pending, timeout)
            state = (read_sched, write_lane, static_lane)
            self._state[loop] = state
        return state

    def _lane(self, method: str):
        """兼容方法：返回对应方法的主车道对象（读调度器或写车道）。"""
        read_sched, write_lane, _static_lane = self._loop_state()
        return read_sched if method.upper() in ("GET", "HEAD", "OPTIONS") else write_lane

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path", "")
        method = str(scope.get("method", "GET")).upper()
        request_id = _resolve_asgi_request_id(scope, self._secret)
        diag = get_diagnostics_engine()

        # 非 /api/ 请求（健康检查、静态首页等）不进入 API 并发队列，但仍参与轻量计时。
        if not path.startswith("/api/"):
            trace = RequestTimingTrace(
                request_id=request_id,
                method=method,
                path=sanitize_diag_path(path),
                lane="bypass",
            )
            await self._invoke_with_trace(trace, scope, receive, send, diag)
            return

        lane_name = self._classifier(method, path)
        read_sched, write_lane, static_lane = self._loop_state()

        if lane_name == "plugin_static":
            outcome = await static_lane.acquire()
            release_fn = lambda: static_lane.release()
        elif lane_name == "write":
            outcome = await write_lane.acquire()
            release_fn = lambda: write_lane.release()
        else:
            outcome = await read_sched.acquire(lane_name)
            release_fn = lambda tok=outcome.token: read_sched.release(tok)

        trace = RequestTimingTrace(
            request_id=request_id,
            method=method,
            path=sanitize_diag_path(path),
            lane=lane_name,
            asgi_queue_ms=outcome.queue_ms,
            rejected_reason=outcome.reason,
            active_in_lane=outcome.active,
            waiting_in_lane=outcome.waiting,
        )

        if not outcome.granted:
            trace.status_code = 503
            diag.record_http_trace(trace)
            body = json.dumps(
                {
                    "status": 0,
                    "message": "服务繁忙，请稍后重试",
                    "code": "SERVER_BUSY",
                },
                ensure_ascii=False,
            ).encode()
            await send(
                {
                    "type": "http.response.start",
                    "status": 503,
                    "headers": [
                        (b"content-type", b"application/json; charset=utf-8"),
                        (b"retry-after", b"1"),
                        (b"cache-control", b"no-store"),
                        (b"x-request-id", request_id.encode("ascii", errors="ignore")),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": body})
            return

        try:
            await self._invoke_with_trace(trace, scope, receive, send, diag)
        finally:
            release_fn()

    async def _invoke_with_trace(self, trace: RequestTimingTrace, scope, receive, send, diag):
        started = time.monotonic()

        async def _wrapped_send(message):
            if message.get("type") == "http.response.start":
                trace.status_code = int(message.get("status") or 0)
                for k, v in message.get("headers") or ():
                    if k.lower() == b"content-type" and b"text/event-stream" in v.lower():
                        trace.is_stream = True
                        break
            await send(message)

        try:
            with bind_request_trace(trace):
                await self.app(scope, receive, _wrapped_send)
        finally:
            trace.asgi_exec_ms = (time.monotonic() - started) * 1000.0
            diag.record_http_trace(trace)


class DiagnosticTimingASGI:
    """非 PostgreSQL 模式下使用的轻量 ASGI 诊断计时层（不做并发拦截）。"""

    def __init__(self, app):
        self.app = app
        self._secret = _ingress_secret()

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        diag = get_diagnostics_engine()
        if not diag.enabled:
            await self.app(scope, receive, send)
            return
        path = scope.get("path", "")
        method = str(scope.get("method", "GET")).upper()
        lane = classify_http_request(method, path) if path.startswith("/api/") else "bypass"
        trace = RequestTimingTrace(
            request_id=_resolve_asgi_request_id(scope, self._secret),
            method=method,
            path=sanitize_diag_path(path),
            lane=lane,
        )
        started = time.monotonic()

        async def _wrapped_send(message):
            if message.get("type") == "http.response.start":
                trace.status_code = int(message.get("status") or 0)
                for k, v in message.get("headers") or ():
                    if k.lower() == b"content-type" and b"text/event-stream" in v.lower():
                        trace.is_stream = True
                        break
            await send(message)

        try:
            with bind_request_trace(trace):
                await self.app(scope, receive, _wrapped_send)
        finally:
            trace.asgi_exec_ms = (time.monotonic() - started) * 1000.0
            diag.record_http_trace(trace)
