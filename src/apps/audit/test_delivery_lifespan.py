"""Lifecycle tests do not start the durable runtime or require a database."""
import asyncio

import pytest

from src.apps.audit.services import asgi, delivery


def test_preload_constructor_does_not_start_and_lifespan_stops_off_loop(monkeypatch):
    calls = []

    async def app(scope, receive, send):
        calls.append("app")

    monkeypatch.setattr(asgi, "start_if_enabled", lambda: calls.append("start"))
    monkeypatch.setattr(asgi, "stop_if_running", lambda: calls.append("stop"))
    wrapped = asgi.AuditDeliveryASGI(app)
    assert calls == []

    async def run():
        incoming = iter(({"type": "lifespan.startup"}, {"type": "lifespan.shutdown"}))
        messages = []

        async def receive():
            return next(incoming)

        async def send(message):
            messages.append(message["type"])

        await wrapped({"type": "lifespan"}, receive, send)
        assert messages == ["lifespan.startup.complete", "lifespan.shutdown.complete"]
        await wrapped({"type": "http"}, receive, send)

    asyncio.run(run())
    assert calls == ["start", "stop", "start", "app"]


def test_after_fork_resets_inherited_runtime_and_lock(monkeypatch):
    import threading
    old_lock = threading.Lock()
    monkeypatch.setattr(delivery, "_lock", old_lock)
    monkeypatch.setattr(delivery, "_runtime", object())
    monkeypatch.setattr(delivery, "_pid", 123)
    delivery._reset_after_fork()
    assert delivery._runtime is None
    assert delivery._pid == 0
    assert delivery._lock is not old_lock
