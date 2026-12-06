from __future__ import annotations

import asyncio
import time
from types import SimpleNamespace

import pytest
from src.util.sse_stream import (
    _SUBSCRIBERS,
    _async_event_iterator,
    _event_iterator,
    SSE_EVENT_ID_FIELD,
    publish_compatible_sse_event,
    publish_sse_event,
    serve_sse_asgi,
    streaming_sse_response,
)


def test_event_iterator_unregisters_subscriber_on_close():
    iterator = _event_iterator("unit-close", heartbeat_seconds=30, poll_seconds=0.001)

    assert next(iterator) == ": stream-open\n\n"
    assert "unit-close" in _SUBSCRIBERS

    iterator.close()

    assert "unit-close" not in _SUBSCRIBERS


def test_event_iterator_returns_control_between_heartbeats():
    iterator = _event_iterator("unit-poll", heartbeat_seconds=30, poll_seconds=0.001)

    assert next(iterator) == ": stream-open\n\n"
    started = time.perf_counter()
    chunk = next(iterator)
    elapsed = time.perf_counter() - started

    assert chunk == ": keep-alive\n\n"
    assert elapsed < 0.1
    iterator.close()


def test_event_iterator_emits_named_heartbeat_at_heartbeat_interval():
    iterator = _event_iterator("unit-heartbeat", heartbeat_seconds=0.001, poll_seconds=0.001)

    assert next(iterator) == ": stream-open\n\n"
    assert next(iterator) == "event: keep-alive\ndata: {}\n\n"
    iterator.close()


def test_event_iterator_delivers_published_event():
    iterator = _event_iterator("unit-event", heartbeat_seconds=30, poll_seconds=0.001)

    assert next(iterator) == ": stream-open\n\n"
    publish_sse_event("unit-event", "message", {"text": "ok"})

    assert next(iterator) == 'event: message\ndata: {"text": "ok"}\n\n'
    iterator.close()


def test_publish_compatible_sse_event_adds_shared_event_id(monkeypatch):
    sent = []
    monkeypatch.setattr(
        "django_eventstream.send_event",
        lambda channel, event, payload: sent.append((channel, event, payload)),
    )
    iterator = _event_iterator("unit-compatible", heartbeat_seconds=30, poll_seconds=0.001)

    assert next(iterator) == ": stream-open\n\n"
    payload = publish_compatible_sse_event("unit-compatible", "message", {"text": "ok"})
    chunk = next(iterator)
    iterator.close()

    assert sent[0][0] == "unit-compatible"
    assert sent[0][1] == "message"
    assert payload[SSE_EVENT_ID_FIELD]
    assert sent[0][2][SSE_EVENT_ID_FIELD] == payload[SSE_EVENT_ID_FIELD]
    assert payload[SSE_EVENT_ID_FIELD] in chunk


@pytest.mark.asyncio
async def test_async_event_iterator_unregisters_subscriber_on_close():
    iterator = _async_event_iterator("unit-async-close", heartbeat_seconds=30, poll_seconds=0.001)

    assert await anext(iterator) == ": stream-open\n\n"
    assert "unit-async-close" in _SUBSCRIBERS

    await iterator.aclose()

    assert "unit-async-close" not in _SUBSCRIBERS


@pytest.mark.asyncio
async def test_async_event_iterator_delivers_published_event():
    iterator = _async_event_iterator("unit-async-event", heartbeat_seconds=30, poll_seconds=0.001)

    assert await anext(iterator) == ": stream-open\n\n"
    publish_sse_event("unit-async-event", "message", {"text": "ok"})

    assert await anext(iterator) == 'event: message\ndata: {"text": "ok"}\n\n'
    await iterator.aclose()


def test_streaming_sse_response_uses_async_iterator_for_asgi_request():
    response = streaming_sse_response(
        "unit-response-mode",
        request=SimpleNamespace(scope={"type": "http"}),
    )

    assert response.is_async is True


@pytest.mark.asyncio
async def test_serve_sse_asgi_unregisters_on_http_disconnect():
    received = asyncio.Queue()
    sent = []

    await received.put({"type": "http.request", "body": b"", "more_body": False})

    async def receive():
        return await received.get()

    async def send(message):
        sent.append(message)
        if (
            message.get("type") == "http.response.body"
            and message.get("body") == b": stream-open\n\n"
        ):
            await received.put({"type": "http.disconnect"})

    await serve_sse_asgi(
        {"type": "http", "path": "/unit"},
        receive,
        send,
        "unit-asgi-disconnect",
        poll_seconds=0.001,
    )

    assert "unit-asgi-disconnect" not in _SUBSCRIBERS
    assert sent[0]["type"] == "http.response.start"
    assert sent[1]["body"] == b": stream-open\n\n"


@pytest.mark.asyncio
async def test_serve_sse_asgi_delivers_published_event():
    received = asyncio.Queue()
    sent = []

    await received.put({"type": "http.request", "body": b"", "more_body": False})

    async def receive():
        return await received.get()

    async def send(message):
        sent.append(message)
        if (
            message.get("type") == "http.response.body"
            and message.get("body", b"").startswith(b"event: message")
        ):
            await received.put({"type": "http.disconnect"})

    task = asyncio.create_task(
        serve_sse_asgi(
            {"type": "http", "path": "/unit"},
            receive,
            send,
            "unit-asgi-event",
            poll_seconds=0.001,
        )
    )
    while "unit-asgi-event" not in _SUBSCRIBERS:
        await asyncio.sleep(0)

    publish_sse_event("unit-asgi-event", "message", {"text": "ok"})
    await task

    bodies = [message.get("body", b"") for message in sent]
    assert b'event: message\ndata: {"text": "ok"}\n\n' in bodies
    assert "unit-asgi-event" not in _SUBSCRIBERS
