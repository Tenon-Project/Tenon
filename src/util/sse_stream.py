from __future__ import annotations

import asyncio
import json
import os
import queue
import threading
import time
import uuid
from collections import defaultdict
from collections.abc import Iterator
from contextlib import suppress
from dataclasses import dataclass
from typing import Any, Callable

from django.http import StreamingHttpResponse


class _AsyncSubscriber:
    def __init__(self, loop: asyncio.AbstractEventLoop):
        self.loop = loop
        self.queue: asyncio.Queue[tuple[str, Any]] = asyncio.Queue(maxsize=100)
        self.closed = False

    def publish(self, item: tuple[str, Any]) -> None:
        def _put() -> None:
            if self.closed:
                return
            try:
                self.queue.put_nowait(item)
            except asyncio.QueueFull:
                pass

        try:
            self.loop.call_soon_threadsafe(_put)
        except RuntimeError:
            pass

    def close(self) -> None:
        self.closed = True


_SUBSCRIBERS: dict[str, set[Any]] = defaultdict(set)
_SUBSCRIBERS_LOCK = threading.Lock()
SSE_EVENT_ID_FIELD = "_sse_event_id"


def publish_sse_event(channel: str, event: str, data: Any) -> None:
    """Publish an event to in-process SSE subscribers.

    This is a local fallback for ASGI deployments where django-eventstream's
    GRIP request object is not present.
    """
    with _SUBSCRIBERS_LOCK:
        subscribers = list(_SUBSCRIBERS.get(channel, ()))
    for subscriber in subscribers:
        try:
            if isinstance(subscriber, _AsyncSubscriber):
                subscriber.publish((event, data))
            else:
                subscriber.put_nowait((event, data))
        except queue.Full:
            pass


# 跨进程桥：worker/scheduler 进程产生的事件经 Redis pub/sub 转发给持有订阅者的 Panel 进程。
_BRIDGE_CHANNEL = "tenon:sse_bridge"
_BRIDGE_ORIGIN = f"{os.getpid()}:{uuid.uuid4().hex[:8]}"
_bridge_started = False
_bridge_lock = threading.Lock()


def _bridge_redis_client():
    import redis
    from django.conf import settings

    options = dict(getattr(settings, "EVENTSTREAM_REDIS", {}) or {})
    return redis.Redis(socket_connect_timeout=2, **options)


def _bridge_publish(channel: str, event: str, data: Any) -> None:
    try:
        message = json.dumps({"origin": _BRIDGE_ORIGIN, "channel": channel, "event": event, "data": data}, ensure_ascii=False)
        _bridge_redis_client().publish(_BRIDGE_CHANNEL, message)
    except Exception:
        # Redis 不可用时降级为仅进程内推送（前端仍有轮询兜底）
        pass


def _bridge_listen_forever() -> None:
    while True:
        try:
            pubsub = _bridge_redis_client().pubsub(ignore_subscribe_messages=True)
            pubsub.subscribe(_BRIDGE_CHANNEL)
            for item in pubsub.listen():
                try:
                    msg = json.loads(item["data"])
                except Exception:
                    continue
                if msg.get("origin") == _BRIDGE_ORIGIN:
                    continue
                publish_sse_event(msg["channel"], msg["event"], msg["data"])
        except Exception:
            time.sleep(3)


def ensure_sse_bridge_listener() -> None:
    """在持有 SSE 订阅者的进程中启动一次 Redis 桥接监听线程。"""
    global _bridge_started
    with _bridge_lock:
        if _bridge_started:
            return
        _bridge_started = True
    threading.Thread(target=_bridge_listen_forever, name="sse-bridge", daemon=True).start()


def attach_sse_event_id(data: Any, *, event_id: str | None = None) -> Any:
    """Return a payload copy with a stable event id when the payload is a dict."""
    if not isinstance(data, dict):
        return data
    payload = dict(data)
    payload.setdefault(SSE_EVENT_ID_FIELD, event_id or str(uuid.uuid4()))
    return payload


def publish_compatible_sse_event(
    channel: str,
    event: str,
    data: Any,
    *,
    logger: Any = None,
    log_prefix: str = "SSE",
    django_send_event: Callable[[str, str, Any], Any] | None = None,
) -> Any:
    """Publish an SSE event to both supported transport backends.

    ``django-eventstream`` handles GRIP-enabled requests, while
    ``streaming_sse_response`` uses the in-process subscriber registry for
    plain ASGI/dev deployments. During the migration period both transports can
    exist in different deployments, so producers publish to both backends. Dict
    payloads receive a shared ``_sse_event_id`` so clients can safely ignore
    duplicate delivery if both paths are observed.
    """
    payload = attach_sse_event_id(data)
    send_event = django_send_event
    if send_event is None:
        try:
            import django_eventstream
        except ImportError:
            send_event = None
        else:
            send_event = django_eventstream.send_event

    if send_event is not None:
        try:
            send_event(channel, event, payload)
        except Exception as exc:
            if logger is not None:
                logger.warning(f"[{log_prefix}] django-eventstream 推送失败，事件可能未送达 GRIP 订阅端: {exc}")

    publish_sse_event(channel, event, payload)
    _bridge_publish(channel, event, payload)
    return payload


def _format_sse_event(event: str, data: Any) -> str:
    if isinstance(data, str):
        payload = data
    else:
        payload = json.dumps(data, ensure_ascii=False)
    lines = payload.splitlines() or [""]
    body = "".join(f"data: {line}\n" for line in lines)
    return f"event: {event}\n{body}\n"


def _event_iterator(
    channel: str,
    heartbeat_seconds: float,
    *,
    poll_seconds: float = 1.0,
) -> Iterator[str]:
    heartbeat_interval = max(float(heartbeat_seconds), 0.001)
    poll_interval = max(min(float(poll_seconds), heartbeat_interval), 0.001)
    subscriber: queue.Queue[tuple[str, Any]] = queue.Queue(maxsize=100)
    with _SUBSCRIBERS_LOCK:
        _SUBSCRIBERS[channel].add(subscriber)
    try:
        next_heartbeat = time.monotonic() + heartbeat_interval
        yield ": stream-open\n\n"
        while True:
            timeout = min(poll_interval, max(next_heartbeat - time.monotonic(), 0.0))
            try:
                event, data = subscriber.get(timeout=timeout)
            except queue.Empty:
                now = time.monotonic()
                if now >= next_heartbeat:
                    next_heartbeat = now + heartbeat_interval
                    yield "event: keep-alive\ndata: {}\n\n"
                else:
                    yield ": keep-alive\n\n"
                continue
            next_heartbeat = time.monotonic() + heartbeat_interval
            yield _format_sse_event(event, data)
    finally:
        with _SUBSCRIBERS_LOCK:
            subscribers = _SUBSCRIBERS.get(channel)
            if subscribers is not None:
                subscribers.discard(subscriber)
                if not subscribers:
                    _SUBSCRIBERS.pop(channel, None)


async def _async_event_iterator(
    channel: str,
    heartbeat_seconds: float,
    *,
    poll_seconds: float = 1.0,
):
    heartbeat_interval = max(float(heartbeat_seconds), 0.001)
    poll_interval = max(min(float(poll_seconds), heartbeat_interval), 0.001)
    subscriber = _AsyncSubscriber(asyncio.get_running_loop())
    with _SUBSCRIBERS_LOCK:
        _SUBSCRIBERS[channel].add(subscriber)
    try:
        next_heartbeat = time.monotonic() + heartbeat_interval
        yield ": stream-open\n\n"
        while True:
            timeout = min(poll_interval, max(next_heartbeat - time.monotonic(), 0.0))
            try:
                event, data = await asyncio.wait_for(subscriber.queue.get(), timeout=timeout)
            except asyncio.TimeoutError:
                now = time.monotonic()
                if now >= next_heartbeat:
                    next_heartbeat = now + heartbeat_interval
                    yield "event: keep-alive\ndata: {}\n\n"
                else:
                    yield ": keep-alive\n\n"
                continue
            next_heartbeat = time.monotonic() + heartbeat_interval
            yield _format_sse_event(event, data)
    finally:
        subscriber.close()
        with _SUBSCRIBERS_LOCK:
            subscribers = _SUBSCRIBERS.get(channel)
            if subscribers is not None:
                subscribers.discard(subscriber)
                if not subscribers:
                    _SUBSCRIBERS.pop(channel, None)


def streaming_sse_response(
    channel: str,
    *,
    request=None,
    heartbeat_seconds: int = 20,
    poll_seconds: float = 1.0,
    async_stream: bool | None = None,
) -> StreamingHttpResponse:
    if async_stream is None:
        try:
            request.scope
        except AttributeError:
            use_async_stream = False
        else:
            use_async_stream = request is not None
    else:
        use_async_stream = async_stream
    ensure_sse_bridge_listener()
    iterator = (
        _async_event_iterator(channel, heartbeat_seconds, poll_seconds=poll_seconds)
        if use_async_stream
        else _event_iterator(channel, heartbeat_seconds, poll_seconds=poll_seconds)
    )
    response = StreamingHttpResponse(
        iterator,
        content_type="text/event-stream",
    )
    response["Cache-Control"] = "no-cache"
    response["X-Accel-Buffering"] = "no"
    return response


async def _producer_event_iterator(
    channel: str,
    producer: Callable[[], list[tuple[str, Any]]],
    *,
    interval_seconds: float,
    min_interval_seconds: float,
):
    """按连接生成专属事件：连接时、频道有变更时、以及每 interval_seconds 运行一次 producer。

    producer 是同步函数（可访问 DB），在线程中执行；返回需要推送给**本连接**的 (event, data) 列表。
    频道事件只作为“唤醒信号”，数据不经共享频道广播，因此可安全携带按用户权限过滤的内容。
    """
    from asgiref.sync import sync_to_async
    from django.db import close_old_connections

    def _run() -> list[tuple[str, Any]]:
        close_old_connections()
        try:
            return producer()
        finally:
            close_old_connections()

    run_in_thread = sync_to_async(_run, thread_sensitive=False)
    subscriber = _AsyncSubscriber(asyncio.get_running_loop())
    with _SUBSCRIBERS_LOCK:
        _SUBSCRIBERS[channel].add(subscriber)
    try:
        yield ": stream-open\n\n"
        last_run = 0.0
        woken = True  # 连接建立后立即推一次快照
        while True:
            if woken:
                remaining = min_interval_seconds - (time.monotonic() - last_run)
                if remaining > 0:
                    await asyncio.sleep(remaining)
                while not subscriber.queue.empty():
                    subscriber.queue.get_nowait()
                last_run = time.monotonic()
                try:
                    items = await run_in_thread()
                except Exception:
                    items = []
                for event, data in items:
                    yield _format_sse_event(event, attach_sse_event_id(data))
                if not items:
                    yield ": keep-alive\n\n"
            try:
                await asyncio.wait_for(subscriber.queue.get(), timeout=interval_seconds)
            except asyncio.TimeoutError:
                pass
            woken = True
    finally:
        subscriber.close()
        with _SUBSCRIBERS_LOCK:
            subscribers = _SUBSCRIBERS.get(channel)
            if subscribers is not None:
                subscribers.discard(subscriber)
                if not subscribers:
                    _SUBSCRIBERS.pop(channel, None)


def streaming_sse_producer_response(
    channel: str,
    producer: Callable[[], list[tuple[str, Any]]],
    *,
    interval_seconds: float = 10.0,
    min_interval_seconds: float = 1.0,
) -> StreamingHttpResponse:
    ensure_sse_bridge_listener()
    response = StreamingHttpResponse(
        _producer_event_iterator(
            channel,
            producer,
            interval_seconds=interval_seconds,
            min_interval_seconds=min_interval_seconds,
        ),
        content_type="text/event-stream",
    )
    response["Cache-Control"] = "no-cache"
    response["X-Accel-Buffering"] = "no"
    return response


@dataclass(frozen=True)
class SSEPollResult:
    """一次轮询产出的事件集合与结束标记。

    Attributes:
        events: 需要推送给当前连接的 ``(event, data)`` 序列。
        done: 为 True 时推送完本批事件后结束流。
    """

    events: tuple[tuple[str, Any], ...] = ()
    done: bool = False


async def _polling_event_iterator(
    producer: Callable[[], SSEPollResult],
    *,
    interval_seconds: float,
    max_duration_seconds: float,
):
    """按固定间隔在受限线程中执行 producer，非阻塞地推送 SSE。

    producer 为同步函数（可安全访问 ORM），在 ``sync_to_async`` 线程中执行，
    不会占用事件循环；等待改用 ``asyncio.sleep``，因此单连接不再长期占用
    同步工作线程（Daphne 下的线程池耗尽风险）。
    """
    from asgiref.sync import sync_to_async
    from django.db import close_old_connections

    def _run() -> SSEPollResult:
        close_old_connections()
        try:
            return producer()
        finally:
            close_old_connections()

    run_in_thread = sync_to_async(_run, thread_sensitive=False)
    interval = max(float(interval_seconds), 0.001)
    deadline = time.monotonic() + max(float(max_duration_seconds), 0.0)
    while True:
        try:
            result = await run_in_thread()
        except Exception:
            yield _format_sse_event("error", {"detail": "poll_failed"})
            return
        for event, data in result.events:
            yield _format_sse_event(event, attach_sse_event_id(data))
        if result.done:
            return
        if time.monotonic() >= deadline:
            yield _format_sse_event("timeout", {"detail": "poll_window_exhausted"})
            return
        await asyncio.sleep(interval)


def _polling_event_iterator_sync(
    producer: Callable[[], SSEPollResult],
    *,
    interval_seconds: float,
    max_duration_seconds: float,
) -> Iterator[str]:
    """同步上下文（WSGI/测试客户端）的轮询 SSE 生成器。

    ASGI 生产部署走 :func:`_polling_event_iterator` 的异步路径；同步路径仅用于
    没有事件循环的运行环境，保持流式响应语义与终态结束行为一致。
    """
    from django.db import close_old_connections

    interval = max(float(interval_seconds), 0.001)
    deadline = time.monotonic() + max(float(max_duration_seconds), 0.0)
    while True:
        close_old_connections()
        try:
            result = producer()
        except Exception:
            yield _format_sse_event("error", {"detail": "poll_failed"})
            return
        finally:
            close_old_connections()
        for event, data in result.events:
            yield _format_sse_event(event, attach_sse_event_id(data))
        if result.done:
            return
        if time.monotonic() >= deadline:
            yield _format_sse_event("timeout", {"detail": "poll_window_exhausted"})
            return
        time.sleep(interval)


def _is_asgi_request(request) -> bool:
    """判断请求是否来自 ASGI 处理器（Daphne/Uvicorn）。"""
    if request is None:
        return False
    try:
        request.scope
    except AttributeError:
        return False
    return True


def polling_sse_response(
    producer: Callable[[], SSEPollResult],
    *,
    request=None,
    interval_seconds: float = 1.0,
    max_duration_seconds: float = 600.0,
) -> StreamingHttpResponse:
    """构造轮询型 SSE 响应（任务进度等快照型数据）。

    ASGI 请求使用异步生成器：DB 读取在线程池执行，等待走 ``asyncio.sleep``，
    不会长期占用同步工作线程；同步上下文退回阻塞生成器以保证流式语义。

    Args:
        producer: 同步轮询函数，返回本次快照事件与是否结束。
        request: 当前请求，用于判定是否 ASGI。
        interval_seconds: 两次轮询的间隔（秒）。
        max_duration_seconds: 单连接最长持续时间，超时后推送 ``timeout`` 事件并结束。

    Returns:
        ``StreamingHttpResponse``（ASGI 下为异步生成器）。
    """
    if _is_asgi_request(request):
        iterator = _polling_event_iterator(
            producer,
            interval_seconds=interval_seconds,
            max_duration_seconds=max_duration_seconds,
        )
    else:
        iterator = _polling_event_iterator_sync(
            producer,
            interval_seconds=interval_seconds,
            max_duration_seconds=max_duration_seconds,
        )
    response = StreamingHttpResponse(iterator, content_type="text/event-stream")
    response["Cache-Control"] = "no-cache"
    response["X-Accel-Buffering"] = "no"
    return response


def supports_grip_response(request) -> bool:
    try:
        request.grip
    except AttributeError:
        return False
    return True


async def _wait_for_http_disconnect(receive) -> None:
    while True:
        message = await receive()
        if message.get("type") == "http.disconnect":
            return


async def _send_asgi_sse_chunk(send, chunk: str) -> bool:
    try:
        await send(
            {
                "type": "http.response.body",
                "body": chunk.encode("utf-8"),
                "more_body": True,
            }
        )
        return True
    except asyncio.CancelledError:
        raise
    except Exception:
        return False


async def serve_sse_asgi(
    scope,
    receive,
    send,
    channel: str,
    *,
    heartbeat_seconds: int = 20,
    poll_seconds: float = 1.0,
) -> None:
    """Serve an SSE channel directly as ASGI and listen for disconnects.

    Django 4.2's ASGI handler streams ``StreamingHttpResponse`` by awaiting
    the response iterator and doesn't expose ``http.disconnect`` to the view.
    Native ASGI handling keeps dev-server reloads and browser disconnects from
    leaving long-running SSE response tasks behind.
    """
    heartbeat_interval = max(float(heartbeat_seconds), 0.001)
    poll_interval = max(min(float(poll_seconds), heartbeat_interval), 0.001)
    ensure_sse_bridge_listener()
    subscriber = _AsyncSubscriber(asyncio.get_running_loop())
    disconnect_task = asyncio.create_task(_wait_for_http_disconnect(receive))
    with _SUBSCRIBERS_LOCK:
        _SUBSCRIBERS[channel].add(subscriber)
    try:
        await send(
            {
                "type": "http.response.start",
                "status": 200,
                "headers": [
                    (b"content-type", b"text/event-stream"),
                    (b"cache-control", b"no-cache"),
                    (b"x-accel-buffering", b"no"),
                ],
            }
        )
        if not await _send_asgi_sse_chunk(send, ": stream-open\n\n"):
            return

        next_heartbeat = time.monotonic() + heartbeat_interval
        while True:
            timeout = min(poll_interval, max(next_heartbeat - time.monotonic(), 0.0))
            event_task = asyncio.create_task(subscriber.queue.get())
            done, pending = await asyncio.wait(
                {disconnect_task, event_task},
                timeout=timeout,
                return_when=asyncio.FIRST_COMPLETED,
            )
            for task in pending:
                if task is not disconnect_task:
                    task.cancel()
                    with suppress(asyncio.CancelledError):
                        await task

            if disconnect_task in done:
                return

            if event_task in done:
                event, data = event_task.result()
                next_heartbeat = time.monotonic() + heartbeat_interval
                if not await _send_asgi_sse_chunk(send, _format_sse_event(event, data)):
                    return
                continue

            now = time.monotonic()
            if now >= next_heartbeat:
                next_heartbeat = now + heartbeat_interval
                chunk = "event: keep-alive\ndata: {}\n\n"
            else:
                chunk = ": keep-alive\n\n"
            if not await _send_asgi_sse_chunk(send, chunk):
                return
    finally:
        subscriber.close()
        disconnect_task.cancel()
        with suppress(asyncio.CancelledError):
            await disconnect_task
        with _SUBSCRIBERS_LOCK:
            subscribers = _SUBSCRIBERS.get(channel)
            if subscribers is not None:
                subscribers.discard(subscriber)
                if not subscribers:
                    _SUBSCRIBERS.pop(channel, None)
