"""异步确认 outbox 的事务提交唤醒及恢复测试。"""
from __future__ import annotations

from datetime import timedelta
from uuid import uuid4

import pytest
from django.core.exceptions import ImproperlyConfigured
from django.db import transaction
from django.utils import timezone
from redis.exceptions import ConnectionError as RedisConnectionError

from src.apps.core.guard import tasks
from src.apps.core.guard.contracts import ExecuteResult, GuardKindSpec, Risk
from src.apps.core.guard.models import GuardConfirmation, GuardOutbox
from src.apps.core.guard.registry import build_registry
from src.apps.core.guard.services import dispatch
from src.apps.core.guard.services.entry import GuardEntry
from src.apps.user_manager.models import User
from src.apps.workers.runner import WorkerRunner
from src.apps.workers.task_queue import TaskQueue, WorkerQueueUnavailable
from src.apps.workers import task_queue

pytestmark = pytest.mark.django_db(transaction=True)


class _Handlers:
    executed: list[str] = []

    def summary(self, payload):
        return "确认测试"

    def execute(self, context):
        self.executed.append(context.guard_id)
        return ExecuteResult(ok=True, status="done")


@pytest.fixture
def entry(monkeypatch):
    _Handlers.executed.clear()
    registry = build_registry([
        GuardKindSpec(
            id="demo.wakeup",
            owner="guard",
            label_key="guard.kinds.demo",
            payload_schema=None,
            base_risk=Risk.HIGH,
            scope_kind="system",
            assessors=(),
            grant_match_fields=(),
            handlers=_Handlers,
        ),
    ])
    monkeypatch.setattr(dispatch, "default_guard_registry", lambda: registry)
    return GuardEntry(registry)


@pytest.fixture
def owner():
    return User.objects.create(
        userName="guard-outbox-wakeup",
        password="x",
        passwordSalt="guard-outbox-wakeup",
        disable=False,
    )


def _challenge(owner, *, cooldown=0):
    return GuardConfirmation.objects.create(
        kind_id="demo.wakeup",
        actor_kind="user",
        actor_user_id=owner.id,
        owner_user_id=owner.id,
        risk=int(Risk.HIGH),
        strength="click",
        mode="async",
        status="challenged",
        payload={"name": "test"},
        payload_hash="a" * 64,
        cooldown_seconds=cooldown,
        summary="确认测试",
        challenge_expires_at=timezone.now() + timedelta(minutes=5),
    )


def _outbox(confirmation):
    return GuardOutbox.objects.get(
        guard_id=confirmation.id, action="confirm_execute", revision=confirmation.revision,
    )


def _wake_key(outbox):
    return f"guard:outbox:wake:{outbox.id}"


def test_wakeup_only_after_commit_and_not_on_rollback_or_replay(entry, owner, monkeypatch):
    queued = []
    monkeypatch.setattr(TaskQueue, "enqueue", staticmethod(lambda **kw: queued.append(kw)))

    confirmation = _challenge(owner)
    aborted = _challenge(owner)
    with transaction.atomic():
        receipt = entry.confirm(str(confirmation.id), actor_user_id=owner.id)
        assert receipt.guard_id == str(confirmation.id)
        assert _outbox(confirmation).status == "pending"
        assert queued == []
        assert _Handlers.executed == []
    assert queued == [{
        "queue": "default",
        "task_type": "guard.outbox.dispatch",
        "payload": {"limit": 20},
        "idempotency_key": _wake_key(_outbox(confirmation)),
    }]
    assert _Handlers.executed == []

    entry.confirm(str(confirmation.id), actor_user_id=owner.id)
    assert len(queued) == 1
    assert GuardOutbox.objects.filter(guard_id=confirmation.id, action="confirm_execute").count() == 1

    with pytest.raises(RuntimeError, match="rollback"), transaction.atomic():
        entry.confirm(str(aborted.id), actor_user_id=owner.id)
        assert GuardOutbox.objects.filter(guard_id=aborted.id, action="confirm_execute").exists()
        assert len(queued) == 1
        raise RuntimeError("rollback")
    aborted.refresh_from_db()
    assert aborted.status == "challenged"
    assert not GuardOutbox.objects.filter(guard_id=aborted.id).exists()
    assert len(queued) == 1


def test_wakeup_respects_cooldown(entry, owner, monkeypatch):
    queued = []
    monkeypatch.setattr(TaskQueue, "enqueue", staticmethod(lambda **kw: queued.append(kw)))
    confirmation = _challenge(owner, cooldown=60)
    now = timezone.now()
    entry.confirm(str(confirmation.id), actor_user_id=owner.id, now=now)
    assert _outbox(confirmation).next_attempt_at == now + timedelta(seconds=60)
    assert queued == []
    assert tasks.enqueue_outbox_dispatch() is None
    assert tasks.handle_outbox_dispatch({})["claimed"] == 0
    assert _Handlers.executed == []


def test_wakeup_queue_failure_preserves_receipt_and_periodic_recovery(entry, owner, monkeypatch):
    def unavailable(**kwargs):
        raise WorkerQueueUnavailable("test queue unavailable")

    monkeypatch.setattr(TaskQueue, "enqueue", staticmethod(unavailable))
    confirmation = _challenge(owner)
    receipt = entry.confirm(str(confirmation.id), actor_user_id=owner.id)
    assert receipt.guard_id == str(confirmation.id)
    confirmation.refresh_from_db()
    assert confirmation.status == "confirmed"
    assert _outbox(confirmation).status == "pending"
    assert _Handlers.executed == []

    queued = []
    monkeypatch.setattr(TaskQueue, "enqueue", staticmethod(lambda **kw: queued.append(kw) or "task-1"))
    assert tasks.enqueue_outbox_dispatch() == "task-1"
    assert queued[0]["idempotency_key"].startswith("guard:outbox:")
    assert queued[0]["idempotency_key"] != _wake_key(_outbox(confirmation))
    assert tasks.handle_outbox_dispatch(queued[0]["payload"])["succeeded"] == 1
    confirmation.refresh_from_db()
    assert confirmation.status == "succeeded"
    assert _outbox(confirmation).status == "done"
    assert _Handlers.executed == [str(confirmation.id)]


@pytest.mark.integration
def test_actual_queue_two_confirmations_in_same_window_and_replay(entry, owner, monkeypatch):
    try:
        redis = task_queue._redis()
        redis.ping()
    except (ImproperlyConfigured, OSError, RedisConnectionError) as exc:
        pytest.skip(f"requires reachable Django Redis cache backend: {exc}")

    # 独立测试队列避免消费其他集成测试的 default 队列。
    prefix = f"test:guard-outbox-wakeup:{uuid4()}"
    queue_key = f"{prefix}:queue"
    delayed_key = f"{prefix}:delayed"
    monkeypatch.setattr(task_queue, "worker_queue_key", lambda queue: queue_key)
    monkeypatch.setattr(task_queue, "worker_delayed_queue_key", lambda queue: delayed_key)
    try:
        first = _challenge(owner)
        second = _challenge(owner)
        same_time = timezone.now()
        entry.confirm(str(first.id), actor_user_id=owner.id, now=same_time)
        # 第一笔先独立执行，第二笔即使仍处于同一 30s 窗口也不得被吞掉。
        first_task = TaskQueue.dequeue("default", timeout=1)
        assert first_task is not None
        assert first_task["idempotency_key"] == _wake_key(_outbox(first))
        runner = WorkerRunner("default", {"guard.outbox.dispatch": tasks.handle_outbox_dispatch})
        runner._process(first_task)
        first.refresh_from_db()
        assert first.status == "succeeded"

        entry.confirm(str(second.id), actor_user_id=owner.id, now=same_time)
        second_task = TaskQueue.dequeue("default", timeout=1)
        assert second_task is not None
        assert second_task["idempotency_key"] == _wake_key(_outbox(second))
        assert second_task["idempotency_key"] != first_task["idempotency_key"]
        runner._process(second_task)
        second.refresh_from_db()
        assert second.status == "succeeded"

        # 重放真实 worker 任务、另一轮 DB sweep 均不可再次执行。
        runner._process(first_task)
        runner._process(second_task)
        assert tasks.handle_outbox_dispatch({})["claimed"] == 0
        assert _Handlers.executed == [str(first.id), str(second.id)]
        assert _outbox(first).status == _outbox(second).status == "done"
        assert redis.llen(queue_key) == 0
    finally:
        redis.delete(queue_key, delayed_key)
