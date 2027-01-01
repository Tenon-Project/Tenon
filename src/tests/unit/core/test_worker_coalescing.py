"""基于真实 Redis 的按需合并（coalescing）待处理任务契约测试。"""
from concurrent.futures import ThreadPoolExecutor
import os
import shutil
import subprocess
import tempfile
import time

import pytest


@pytest.fixture
def queue_backend(monkeypatch):
    """启动测试独占的 redis-server 并通过 Unix socket 提供隔离的任务队列。"""
    import redis
    from src.apps.workers import task_queue

    executable = shutil.which("redis-server")
    if not executable:
        pytest.skip("redis-server is required for atomic queue contract tests")
    directory = tempfile.TemporaryDirectory(prefix="tn-r-", dir="/tmp")
    socket = f"{directory.name}/redis.sock"
    # 测试自有的 Unix socket，保证不会读到任何已配置或生产环境的 Redis。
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
    """并发生产者按 coalesce_key 合并为同一任务，且不同维度互不干扰。"""
    module, client = queue_backend
    queue = module.TaskQueue
    def enqueue(index):
        """以指定版本号为参数投递一条可合并任务，返回任务 ID。"""
        return queue.enqueue("default", "workspace.migrate", {"version": index},
            idempotency_key=f"version-{index}", coalesce_key="workspace-1")
    with ThreadPoolExecutor(max_workers=20) as pool:
        ids = list(pool.map(enqueue, range(300)))
    assert len(set(ids)) == 1
    assert queue.queue_length("default") == 1
    # 显式启用合并时，隔离粒度为任务类型、队列与 key 三个维度。
    assert queue.enqueue("default", "workspace.migrate", {}, coalesce_key="workspace-2") != ids[0]
    assert queue.enqueue("default", "train.snapshot", {}, coalesce_key="workspace-1") != ids[0]
    assert queue.enqueue("different", "workspace.migrate", {}, coalesce_key="workspace-1") != ids[0]
    # 未改造的旧调用方仍然各自独立入队。
    assert queue.enqueue("default", "legacy", {}, idempotency_key="same") != queue.enqueue("default", "legacy", {}, idempotency_key="same")
    assert queue.queue_length("default") == 5
    first = queue.claim("default", timeout=0)
    assert first.task["task_id"] == ids[0]
    assert enqueue(301) == ids[0]  # 仍在处理中，合并到同一任务
    queue.acknowledge(first)
    assert enqueue(302) != ids[0]  # 处理完成后可投递下一版本


def test_delayed_retry_preserves_reservation_after_old_ack(queue_backend):
    """延迟重试后旧投递的确认不得抹掉合并预约。"""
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
    queue.acknowledge(first)  # 过期的投递不能清除第二次预约
    assert queue.enqueue("default", "workspace.migrate", {}, coalesce_key="workspace") == original
    queue.acknowledge(second)
    assert queue.enqueue("default", "workspace.migrate", {}, coalesce_key="workspace") != original


def test_expired_claim_recovery_keeps_only_one_pending_task(queue_backend):
    """租约过期的认领被回收后，待处理任务仍只保留一条。"""
    module, client = queue_backend
    queue = module.TaskQueue
    original = queue.enqueue("default", "membership", {}, coalesce_key="project")
    first = queue.claim("default", timeout=0)
    # 模拟未能续租的 worker 进程：把租约时间戳改到过去。
    client.zadd(module.worker_claimed_queue_key("default"), {first.lease: time.time() - 1})
    second = queue.claim("default", timeout=0)
    assert second.lease != first.lease and second.task["task_id"] == original
    queue.acknowledge(first)
    assert queue.enqueue("default", "membership", {}, coalesce_key="project") == original
    assert queue.queue_length("default") == 0
    queue.acknowledge(second)
    assert queue.enqueue("default", "membership", {}, coalesce_key="project") != original


def test_legacy_destructive_dequeue_releases_reservation(queue_backend):
    """旧的破坏性 dequeue 出队后同样释放合并预约。"""
    module, _ = queue_backend
    queue = module.TaskQueue
    task_id = queue.enqueue("default", "periodic", {}, coalesce_key="one")
    assert queue.dequeue("default", timeout=1)["task_id"] == task_id
    assert queue.enqueue("default", "periodic", {}, coalesce_key="one") != task_id


@pytest.mark.django_db(transaction=True)
def test_real_runner_preserves_retry_and_result(queue_backend):
    """真实 WorkerRunner 处理可重试失败时保留合并预约与最终结果。"""
    from django.test import override_settings
    from src.apps.workers.runner import WorkerRunner
    from src.plugin_sdk.errors import PluginUnavailableError

    module, redis = queue_backend
    queue = module.TaskQueue
    attempts = []
    def handler(payload):
        """记录每次调用载荷；前三次抛可重试错误，第四次成功。"""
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
    """预约键过期后可重新入队，避免任务被静默丢弃。"""
    module, redis = queue_backend
    queue = module.TaskQueue
    previous = queue.enqueue("default", "test.expiry", {}, coalesce_key="one")
    reservation = module._coalesce_reservation("default", "test.expiry", "one")
    assert redis.ttl(reservation) > 0
    # 队列与预约共用同一有界保留窗口；数据过期后后续的维护清理
    # 可以重新入队，而不是把任务静默丢掉。
    redis.pexpire(reservation, 50)
    redis.pexpire(module.worker_queue_key("default"), 50)
    time.sleep(0.1)
    assert queue.enqueue("default", "test.expiry", {}, coalesce_key="one") != previous
    assert queue.queue_length("default") == 1


@pytest.mark.django_db(transaction=True)
def test_routine_queue_logs_are_debug_and_task_still_completes(queue_backend):
    """普通收发日志使用 DEBUG，任务仍按真实队列完成并持久化结果。"""
    from unittest.mock import patch
    from django.test import override_settings
    from src.apps.workers import runner as runner_module

    module, _ = queue_backend
    queue = module.TaskQueue
    with (
        override_settings(CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}),
        patch.object(module.Log, "debug") as debug,
        patch.object(module.Log, "info") as info,
    ):
        runner = runner_module.WorkerRunner("default", {"test.periodic-logging": lambda payload: {"synced": True}})
        task_id = queue.enqueue("default", "test.periodic-logging", {}, idempotency_key="periodic-logging")
        runner._process_delivery(queue.claim("default", timeout=0))
        assert queue.get_result(task_id) == {"status": "ok", "result": {"synced": True}}
    debug_text = "\\n".join(str(c.args[0]) for c in debug.call_args_list if c.args)
    info_text = "\\n".join(str(c.args[0]) for c in info.call_args_list if c.args)
    for message in ("Worker enqueue:", "Worker: received task", f"Worker: task {task_id} (test.periodic-logging) completed"):
        assert message in debug_text
        assert message not in info_text
