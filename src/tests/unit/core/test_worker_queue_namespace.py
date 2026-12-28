"""Worker Redis 键命名空间隔离回归测试。"""

from __future__ import annotations

from django.conf import settings


def test_sqlite_debug_runtime_uses_isolated_worker_namespace(monkeypatch) -> None:
    """本地 SQLite 开发进程不得消费默认生产 Worker 队列。"""
    from src.apps.workers.keys import worker_queue_key, worker_result_key

    monkeypatch.delenv("TENON_WORKER_QUEUE_NAMESPACE", raising=False)
    monkeypatch.setattr(settings, "DEBUG", True)
    monkeypatch.setattr(settings, "BASE_DIR", "/tmp/tenon-local")
    monkeypatch.setattr(
        settings,
        "DATABASES",
        {
            "default": {
                "ENGINE": "django.db.backends.sqlite3",
                "NAME": "/tmp/tenon-local/db.sqlite3",
            },
        },
    )

    queue_key = worker_queue_key("default")
    result_key = worker_result_key("task-1")

    assert queue_key.startswith("sm:worker:local-")
    assert queue_key.endswith(":queue:default")
    assert result_key.startswith("sm:worker:local-")
    assert result_key.endswith(":result:task-1")


def test_postgresql_runtime_preserves_default_worker_keys(monkeypatch) -> None:
    """非 SQLite 部署继续使用现有默认键，避免生产队列迁移。"""
    from src.apps.workers.keys import worker_idempotency_key, worker_queue_key

    monkeypatch.delenv("TENON_WORKER_QUEUE_NAMESPACE", raising=False)
    monkeypatch.setattr(settings, "DEBUG", False)
    monkeypatch.setattr(
        settings,
        "DATABASES",
        {
            "default": {
                "ENGINE": "django.db.backends.postgresql",
                "NAME": "tenon",
            },
        },
    )

    assert worker_queue_key("default") == "sm:worker:queue:default"
    assert worker_idempotency_key("same-task") == "worker:idempotency:same-task"


def test_explicit_worker_namespace_is_validated(monkeypatch) -> None:
    """显式命名空间只能使用受控字符，防止 Redis 键注入。"""
    import pytest

    from src.apps.workers.keys import worker_queue_key

    monkeypatch.setenv("TENON_WORKER_QUEUE_NAMESPACE", "dev/team")

    with pytest.raises(ValueError, match="命名空间"):
        worker_queue_key("default")


def test_task_queue_uses_runtime_namespace(monkeypatch) -> None:
    """生产者和消费者必须通过同一个键构造器访问队列。"""
    from src.apps.workers import task_queue

    calls: list[tuple[str, str]] = []

    class FakeRedis:
        """记录 TaskQueue 对 Redis 的写入键。"""

        def lpush(self, key: str, value: str) -> None:
            """记录列表写入。"""
            calls.append((key, value))

        def expire(self, key: str, ttl_seconds: int) -> None:
            """记录队列 TTL 刷新，不改变断言目标。"""
            assert key == "sm:worker:local-test:queue:default"
            assert ttl_seconds > 0

    monkeypatch.setenv("TENON_WORKER_QUEUE_NAMESPACE", "local-test")
    monkeypatch.setattr(task_queue, "_redis", lambda: FakeRedis())

    task_queue.TaskQueue.enqueue("default", "tests.echo", {"value": 1})

    assert calls[0][0] == "sm:worker:local-test:queue:default"


def test_task_queue_accepts_and_serializes_a_stable_uuid_task_id(monkeypatch) -> None:
    """显式传入的合法 UUID 任务 ID 被原样返回并序列化进队列载荷。"""
    import json
    import uuid

    from src.apps.workers import task_queue

    client = type("FakeRedis", (), {
        "lpush": lambda self, key, value: setattr(self, "encoded", value),
        "expire": lambda self, key, ttl: None,
    })()
    stable_id = str(uuid.uuid4())
    monkeypatch.setattr(task_queue, "_redis", lambda: client)

    returned = task_queue.TaskQueue.enqueue(
        "default",
        "tests.stable",
        {},
        task_id=stable_id,
        idempotency_key="stable-key",
    )

    assert returned == stable_id
    assert json.loads(client.encoded)["task_id"] == stable_id


def test_task_queue_serializes_bounded_runtime_wait_attempts(monkeypatch) -> None:
    """有界的运行时等待次数随延迟任务一并序列化。"""
    import json

    from src.apps.workers import task_queue

    client = type("FakeRedis", (), {
        "zadd": lambda self, key, values: setattr(self, "encoded", next(iter(values))),
        "expire": lambda self, key, ttl: None,
    })()
    monkeypatch.setattr(task_queue, "_redis", lambda: client)

    task_queue.TaskQueue.enqueue(
        "plugin-scheduler",
        "sample.tick",
        {},
        delay_seconds=2,
        runtime_wait_attempts=2,
    )

    assert json.loads(client.encoded)["runtime_wait_attempts"] == 2


def test_task_queue_rejects_a_non_uuid_explicit_task_id(monkeypatch) -> None:
    """非法（非 UUID）的显式任务 ID 直接拒绝入队。"""
    import pytest

    from src.apps.workers import task_queue

    with pytest.raises(ValueError, match="task_id"):
        task_queue.TaskQueue.enqueue("default", "tests.invalid", {}, task_id="not-a-uuid")
