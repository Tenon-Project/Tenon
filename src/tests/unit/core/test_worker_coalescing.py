"""Real Redis tests for opt-in pending-task coalescing."""
from concurrent.futures import ThreadPoolExecutor
import os
import shutil
import subprocess
import tempfile
import time

import pytest


@pytest.fixture
def queue_backend(monkeypatch):
    import redis
    from src.apps.workers import task_queue

    executable = shutil.which("redis-server")
    if not executable:
        pytest.skip("redis-server is required for atomic queue contract tests")
    directory = tempfile.TemporaryDirectory(prefix="tn-r-", dir="/tmp")
    socket = f"{directory.name}/redis.sock"
    # A test-owned Unix socket means no configured or production Redis is read.
    process = subprocess.Popen(
        [executable, "--port", "0", "--unixsocket", socket, "--save", "", "--appendonly", "no"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
    )
    client = redis.Redis(unix_socket_path=socket)
    try:
        deadline = time.monotonic() + 8
        while not os.path.exists(socket):
            if process.poll() is not None or time.monotonic() > deadline:
                pytest.fail("test Redis failed to start: " + (process.stdout.read().decode(errors="replace") if process.poll() is not None else "timeout"))
            time.sleep(0.02)
        assert client.ping()
        monkeypatch.setenv("TENON_WORKER_QUEUE_NAMESPACE", "coalesce-test")
        monkeypatch.setattr(task_queue, "_redis", lambda: client)
        yield task_queue, client
    finally:
        client.close()
        process.terminate()
        process.wait(timeout=8)
        directory.cleanup()


def test_simultaneous_producers_and_independent_work(queue_backend):
    module, client = queue_backend
    queue = module.TaskQueue
    def enqueue(index):
        return queue.enqueue("default", "workspace.migrate", {"version": index},
            idempotency_key=f"version-{index}", coalesce_key="workspace-1")
    with ThreadPoolExecutor(max_workers=20) as pool:
        ids = list(pool.map(enqueue, range(300)))
    assert len(set(ids)) == 1
    assert queue.queue_length("default") == 1
    # Explicit opt-in is isolated by type, queue and key.
    assert queue.enqueue("default", "workspace.migrate", {}, coalesce_key="workspace-2") != ids[0]
    assert queue.enqueue("default", "train.snapshot", {}, coalesce_key="workspace-1") != ids[0]
    assert queue.enqueue("different", "workspace.migrate", {}, coalesce_key="workspace-1") != ids[0]
    # Unmodified legacy callers still get separate deliveries.
    assert queue.enqueue("default", "legacy", {}, idempotency_key="same") != queue.enqueue("default", "legacy", {}, idempotency_key="same")
    assert queue.queue_length("default") == 5
    first = queue.claim("default", timeout=0)
    assert first.task["task_id"] == ids[0]
    assert enqueue(301) == ids[0]  # still processing
    queue.acknowledge(first)
    assert enqueue(302) != ids[0]  # next version can run


def test_delayed_retry_preserves_reservation_after_old_ack(queue_backend):
    module, client = queue_backend
    queue = module.TaskQueue
    original = queue.enqueue("default", "workspace.migrate", {}, idempotency_key="version-1", coalesce_key="workspace")
    first = queue.claim("default", timeout=0)
    token = first.task["coalesce_token"]
    assert first.task["task_id"] == original
    assert queue.enqueue("default", "workspace.migrate", {}, task_id=original,
        idempotency_key="version-1", coalesce_key="workspace", coalesce_from_token=token,
        retryable_error_attempts=1, delay_seconds=1) == original
    queue.acknowledge(first)
    for _ in range(100):
        assert queue.enqueue("default", "workspace.migrate", {}, idempotency_key="version-2", coalesce_key="workspace") == original
    assert queue.queue_length("default") == 0
    assert client.zcard(module.worker_delayed_queue_key("default")) == 1
    second = queue.claim("default", timeout=3)
    assert second.task["task_id"] == original
    assert second.task["coalesce_token"] != token
    assert second.task["retryable_error_attempts"] == 1
    queue.acknowledge(first)  # stale delivery cannot erase second
    assert queue.enqueue("default", "workspace.migrate", {}, coalesce_key="workspace") == original
    queue.acknowledge(second)
    assert queue.enqueue("default", "workspace.migrate", {}, coalesce_key="workspace") != original


def test_expired_claim_recovery_keeps_only_one_pending_task(queue_backend):
    module, client = queue_backend
    queue = module.TaskQueue
    original = queue.enqueue("default", "membership", {}, coalesce_key="project")
    first = queue.claim("default", timeout=0)
    # Simulate a worker process that failed to renew its claim.
    client.zadd(module.worker_claimed_queue_key("default"), {first.lease: time.time() - 1})
    second = queue.claim("default", timeout=0)
    assert second.lease != first.lease and second.task["task_id"] == original
    queue.acknowledge(first)
    assert queue.enqueue("default", "membership", {}, coalesce_key="project") == original
    assert queue.queue_length("default") == 0
    queue.acknowledge(second)
    assert queue.enqueue("default", "membership", {}, coalesce_key="project") != original


def test_legacy_destructive_dequeue_releases_reservation(queue_backend):
    module, _ = queue_backend
    queue = module.TaskQueue
    task_id = queue.enqueue("default", "periodic", {}, coalesce_key="one")
    assert queue.dequeue("default", timeout=1)["task_id"] == task_id
    assert queue.enqueue("default", "periodic", {}, coalesce_key="one") != task_id


def test_real_runner_preserves_retry_and_result(queue_backend):
    from django.test import override_settings
    from src.apps.workers.runner import WorkerRunner
    from src.plugin_sdk.errors import PluginUnavailableError

    module, redis = queue_backend
    queue = module.TaskQueue
    attempts = []
    def handler(payload):
        attempts.append(payload)
        if len(attempts) <= 3:
            raise PluginUnavailableError("temporary provider outage", retry_after=1)
        return {"synced": True}

    with override_settings(CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}):
        runner = WorkerRunner("default", {"test.coalesced-runner": handler})
        task_id = queue.enqueue("default", "test.coalesced-runner", {"version": 1},
            idempotency_key="runner-v1", coalesce_key="project")
        runner._process_delivery(queue.claim("default", timeout=0))
        result = queue.get_result(task_id)
        assert result["status"] == "deferred"
        for _ in range(100):
            assert queue.enqueue("default", "test.coalesced-runner", {"version": 2}, coalesce_key="project") == task_id
        assert redis.zcard(module.worker_delayed_queue_key("default")) == 1
        runner._process_delivery(queue.claim("default", timeout=3))
        assert queue.get_result(task_id) == {"status": "ok", "result": {"synced": True}}
        assert len(attempts) == 4
        assert queue.enqueue("default", "test.coalesced-runner", {"version": 2},
            idempotency_key="runner-v2", coalesce_key="project") != task_id


def test_expired_reservation_is_recoverable(queue_backend):
    module, redis = queue_backend
    queue = module.TaskQueue
    previous = queue.enqueue("default", "test.expiry", {}, coalesce_key="one")
    reservation = module._coalesce_reservation("default", "test.expiry", "one")
    assert redis.ttl(reservation) > 0
    # Queue and reservation share the bounded retention window; if data expires,
    # a later maintenance sweep can enqueue again rather than silently losing work.
    redis.pexpire(reservation, 50)
    redis.pexpire(module.worker_queue_key("default"), 50)
    time.sleep(0.1)
    assert queue.enqueue("default", "test.expiry", {}, coalesce_key="one") != previous
    assert queue.queue_length("default") == 1
