"""PostgreSQL admission and idle session boundary regressions."""

import asyncio
import json
from unittest.mock import Mock, patch

from src.apps.performance.db_connections import release_idle_connection
from src.apps.performance.http_admission import HttpAdmission


async def _request(app, method="POST", path="/api/example"):
    messages = []

    async def receive():
        return {"type": "http.request", "body": b""}

    async def send(message):
        messages.append(message)

    await app({"type": "http", "path": path, "method": method}, receive, send)
    return messages


async def test_read_lane_survives_write_burst_and_overflow():
    entered = asyncio.Event()
    release = asyncio.Event()

    async def app(scope, receive, send):
        if scope["method"] == "POST":
            entered.set()
            await release.wait()
        await send({"type": "http.response.start", "status": 200})
        await send({"type": "http.response.body", "body": b"ok"})

    gate = HttpAdmission(app, read_slots=1, write_slots=1, pending=1, timeout=1)
    running = asyncio.create_task(_request(gate))
    await entered.wait()
    queued = asyncio.create_task(_request(gate))
    await asyncio.sleep(0)
    overflow = await _request(gate)
    assert overflow[0]["status"] == 503
    assert (b"retry-after", b"1") in overflow[0]["headers"]
    assert json.loads(overflow[1]["body"])["code"] == "SERVER_BUSY"
    assert (await _request(gate, "GET"))[0]["status"] == 200
    assert (await _request(gate, "GET", "/api/plugins/example/static/file"))[0]["status"] == 200
    release.set()
    assert (await running)[0]["status"] == (await queued)[0]["status"] == 200


async def test_timeout_and_cancellation_do_not_leak_permits():
    entered = asyncio.Event()
    release = asyncio.Event()

    async def app(scope, receive, send):
        entered.set()
        await release.wait()
        await send({"type": "http.response.start", "status": 200})

    gate = HttpAdmission(app, read_slots=1, write_slots=1, pending=1, timeout=0.02)
    running = asyncio.create_task(_request(gate))
    await entered.wait()
    queued = asyncio.create_task(_request(gate))
    await asyncio.sleep(0)
    queued.cancel()
    try:
        await queued
    except asyncio.CancelledError:
        pass
    assert (await _request(gate))[0]["status"] == 503
    assert gate._lane("POST").waiting == 0
    running.cancel()
    try:
        await running
    except asyncio.CancelledError:
        pass
    release.set()
    assert (await _request(gate))[0]["status"] == 200


def test_release_only_idle_postgresql_connection():
    db = Mock(vendor="postgresql", connection=object(), in_atomic_block=False, autocommit=True)
    with patch("src.apps.performance.db_connections.connections", {"default": db}):
        release_idle_connection()
        db.close.assert_called_once()
        db.reset_mock()
        db.in_atomic_block = True
        release_idle_connection()
        db.in_atomic_block = False
        db.autocommit = False
        release_idle_connection()
        db.autocommit = True
        db.vendor = "sqlite"
        release_idle_connection()
        db.vendor = "postgresql"
        db.connection = None
        release_idle_connection()
        db.close.assert_not_called()


async def test_health_and_stream_messages_are_preserved():
    entered = asyncio.Event()
    release = asyncio.Event()
    bodies = []

    async def app(scope, receive, send):
        if scope["path"] == "/api/upload":
            while True:
                message = await receive()
                bodies.append(message["body"])
                if not message.get("more_body"):
                    break
            await send({"type": "http.response.start", "status": 200})
            entered.set()
            await release.wait()
            await send({"type": "http.response.body", "body": b"done"})
        else:
            await send({"type": "http.response.start", "status": 200})

    gate = HttpAdmission(app, read_slots=1, write_slots=1, pending=0)
    messages = iter([
        {"type": "http.request", "body": b"a", "more_body": True},
        {"type": "http.request", "body": b"b", "more_body": False},
    ])
    forwarded = []

    async def receive():
        return next(messages)

    async def send(message):
        forwarded.append(message)

    running = asyncio.create_task(gate(
        {"type": "http", "path": "/api/upload", "method": "POST"}, receive, send,
    ))
    await entered.wait()
    assert bodies == [b"a", b"b"]
    assert (await _request(gate))[0]["status"] == 503
    assert (await _request(gate, "POST", "/healthz"))[0]["status"] == 200
    assert (await _request(gate, "GET"))[0]["status"] == 200
    release.set()
    await running
    assert forwarded[-1]["body"] == b"done"


def test_env_configuration_requires_explicit_per_process_budget(monkeypatch):
    import pytest

    monkeypatch.setenv("TENON_HTTP_READ_CONCURRENCY", "13")
    monkeypatch.setenv("TENON_HTTP_WRITE_CONCURRENCY", "8")
    monkeypatch.setenv("TENON_HTTP_ACTIVE_BUDGET", "20")
    with pytest.raises(ValueError, match="active budget"):
        HttpAdmission.from_env(None)
    monkeypatch.setenv("TENON_HTTP_ACTIVE_BUDGET", "21")
    assert HttpAdmission.from_env(None).settings[:2] == (13, 8)
    monkeypatch.setenv("TENON_HTTP_QUEUE_TIMEOUT_SECONDS", "inf")
    with pytest.raises(ValueError):
        HttpAdmission.from_env(None)


def test_worker_claim_idle_hook_never_runs_during_continuous_work():
    from src.apps.workers.task_queue import TaskQueue

    callback = Mock()
    client = Mock()
    client.eval.return_value = [b"0" * 33 + b'{"task_id": "present"}', 0]
    with patch("src.apps.workers.task_queue._redis", return_value=client):
        assert TaskQueue.claim("default", timeout=0, on_idle=callback).task["task_id"] == "present"
        callback.assert_not_called()
        client.eval.return_value = [None, 0]
        assert TaskQueue.claim("default", timeout=0, on_idle=callback) is None
        callback.assert_called_once()


def test_worker_claim_idle_hook_is_called_once_before_repeated_polling():
    from src.apps.workers.task_queue import TaskQueue

    callback = Mock()
    client = Mock()
    client.eval.side_effect = [
        [None, 0], [None, 0], [b"0" * 33 + b'{"task_id":"now-ready"}', 0],
    ]
    with patch("src.apps.workers.task_queue._redis", return_value=client), patch(
        "src.apps.workers.task_queue.time.sleep",
    ) as sleep:
        assert TaskQueue.claim("default", timeout=1, on_idle=callback).task["task_id"] == "now-ready"
        callback.assert_called_once()
        assert client.eval.call_count == 3
        assert sleep.call_count == 2
