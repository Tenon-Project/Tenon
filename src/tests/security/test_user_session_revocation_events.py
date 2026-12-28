"""用户会话撤销事实的落库、幂等、投递与恢复测试。

覆盖事务内落库与提交后派发、回滚不发布、幂等键冲突、队列不可用降级、
调度补偿、消费失败重试与重复投递幂等、租约过期恢复以及超龄事实丢弃。
"""
from __future__ import annotations

import uuid
from datetime import timedelta

import pytest
from django.db import transaction
from django.utils import timezone

from src.apps.auth.models import UserSessionRevocationEvent
from src.apps.auth.services import session_revocation_events as service
from src.apps.core.contracts.identity_events import USER_SESSIONS_REVOKED_EVENT


pytestmark = [pytest.mark.django_db(transaction=True), pytest.mark.security]


def test_revocation_fact_is_persisted_in_transaction_and_dispatched_after_commit(monkeypatch):
    """撤销事实应在事务内落库，派发只在提交后发生。"""
    queued = []
    monkeypatch.setattr(
        service,
        "enqueue_user_session_revocation",
        lambda event_id: queued.append(event_id),
    )

    with transaction.atomic():
        payload = service.record_user_sessions_revoked(
            user_id=42,
            reason="logout",
            idempotency_key="logout:test-jti",
        )
        assert queued == []
        assert UserSessionRevocationEvent.objects.filter(event_id=payload.event_id).exists()

    assert queued == [payload.event_id]
    assert payload.to_dict() == {
        "schema_version": 1,
        "event_id": payload.event_id,
        "user_id": 42,
        "reason": "logout",
        "occurred_at": payload.occurred_at.isoformat().replace("+00:00", "Z"),
    }


def test_revocation_fact_rolls_back_without_publishing(monkeypatch):
    """事务回滚后不得发布事件，也不留落库记录。"""
    queued = []
    monkeypatch.setattr(
        service,
        "enqueue_user_session_revocation",
        lambda event_id: queued.append(event_id),
    )

    with pytest.raises(RuntimeError, match="rollback"):
        with transaction.atomic():
            service.record_user_sessions_revoked(
                user_id=43,
                reason="disable",
                idempotency_key="disable:rollback",
            )
            raise RuntimeError("rollback")

    assert queued == []
    assert not UserSessionRevocationEvent.objects.filter(user_id=43).exists()


def test_revocation_fact_idempotency_reuses_exact_fact_and_rejects_conflict(monkeypatch):
    """相同幂等键应复用同一条事实，跨用户复用应判为冲突。"""
    monkeypatch.setattr(service, "enqueue_user_session_revocation", lambda event_id: None)
    first = service.record_user_sessions_revoked(
        user_id=44,
        reason="logout",
        idempotency_key="logout:duplicate",
    )
    second = service.record_user_sessions_revoked(
        user_id=44,
        reason="logout",
        idempotency_key="logout:duplicate",
    )

    assert first.event_id == second.event_id
    assert UserSessionRevocationEvent.objects.filter(user_id=44).count() == 1
    with pytest.raises(ValueError, match="conflict"):
        service.record_user_sessions_revoked(
            user_id=45,
            reason="logout",
            idempotency_key="logout:duplicate",
        )


def test_committed_fact_is_enqueued_without_running_plugin_subscribers(monkeypatch):
    """入队只投递 worker 任务，不在请求路径同步执行插件订阅者。"""
    from src.apps.workers.task_queue import TaskQueue

    calls = []
    monkeypatch.setattr(
        TaskQueue,
        "enqueue",
        lambda queue, task_type, payload, **kwargs: calls.append(
            (queue, task_type, payload, kwargs)
        ) or payload["event_id"],
    )
    event_id = str(uuid.uuid4())

    assert service.enqueue_user_session_revocation(event_id) == {
        "status": "queued",
        "event_id": event_id,
    }
    assert calls == [
        (
            "default",
            "auth.session_revocation.dispatch",
            {"event_id": event_id},
            {
                "task_id": event_id,
                "idempotency_key": f"auth-session-revocation:{event_id}",
            },
        )
    ]


def test_queue_failure_leaves_fact_pending_for_scheduler(monkeypatch):
    """队列不可用时应降级为 deferred 且错误信息不含敏感细节。"""
    from src.apps.workers.task_queue import TaskQueue

    record = _event(user_id=49)
    monkeypatch.setattr(
        TaskQueue,
        "enqueue",
        lambda *args, **kwargs: (_ for _ in ()).throw(RuntimeError("redis secret")),
    )

    assert service.enqueue_user_session_revocation(str(record.event_id)) == {
        "status": "deferred",
        "error_code": "queue_unavailable",
    }
    record.refresh_from_db()
    assert record.status == UserSessionRevocationEvent.STATUS_PENDING
    assert "secret" not in record.last_error_code


def test_scheduler_only_enqueues_due_facts(monkeypatch):
    """调度补偿只入队已到期待投递的事实。"""
    due = _event(user_id=50)
    future = _event(user_id=51)
    UserSessionRevocationEvent.objects.filter(event_id=future.event_id).update(
        next_attempt_at=timezone.now() + timedelta(hours=1)
    )
    queued = []
    monkeypatch.setattr(
        service,
        "enqueue_user_session_revocation",
        lambda event_id: queued.append(event_id) or {"status": "queued"},
    )

    assert service.enqueue_pending_user_session_revocations(limit=10) == {
        "queued": 1,
        "deferred": 0,
    }
    assert queued == [str(due.event_id)]


def test_offline_consumer_keeps_fact_pending_then_replays_after_recovery(monkeypatch):
    """订阅者不可用时事实保持 pending，恢复后可重放投递。"""
    record = _event(user_id=46)
    from src.apps.plugin.core.event_bus import EventBus

    bus = EventBus()
    monkeypatch.setattr(bus, "get_subscribers", lambda event_name: [])
    assert service.dispatch_user_session_revocation(str(record.event_id)) == {
        "status": "deferred",
        "error_code": "subscriber_unavailable",
    }
    record.refresh_from_db()
    assert record.status == UserSessionRevocationEvent.STATUS_PENDING
    assert record.last_error_code == "subscriber_unavailable"

    UserSessionRevocationEvent.objects.filter(event_id=record.event_id).update(
        next_attempt_at=timezone.now() - timedelta(seconds=1)
    )
    delivered = []
    monkeypatch.setattr(bus, "get_subscribers", lambda event_name: [object()])
    monkeypatch.setattr(
        bus,
        "publish_sync_strict",
        lambda name, payload, source_plugin: delivered.append(
            (name, payload, source_plugin)
        ),
    )

    assert service.dispatch_pending_user_session_revocations(limit=10) == {
        "delivered": 1,
        "deferred": 0,
        "failed": 0,
    }
    record.refresh_from_db()
    assert record.status == UserSessionRevocationEvent.STATUS_DELIVERED
    assert record.delivered_at is not None
    assert delivered == [
        (
            USER_SESSIONS_REVOKED_EVENT,
            {
                "schema_version": 1,
                "event_id": str(record.event_id),
                "user_id": 46,
                "reason": "logout",
                "occurred_at": record.occurred_at.isoformat().replace("+00:00", "Z"),
            },
            "system",
        )
    ]


def test_consumer_failure_is_retried_and_duplicate_delivery_is_idempotent_boundary(monkeypatch):
    """消费失败应计数重试，重复投递不得二次触达订阅者。"""
    record = _event(user_id=47, reason="disable")
    from src.apps.plugin.core.event_bus import EventBus

    bus = EventBus()
    monkeypatch.setattr(bus, "get_subscribers", lambda event_name: [object()])

    def fail(*args, **kwargs):
        """模拟订阅者抛出含敏感细节的上游异常。"""
        raise RuntimeError("sensitive upstream detail")

    monkeypatch.setattr(bus, "publish_sync_strict", fail)
    result = service.dispatch_user_session_revocation(str(record.event_id))
    assert result == {"status": "failed", "error_code": "subscriber_failed"}
    record.refresh_from_db()
    assert record.status == UserSessionRevocationEvent.STATUS_PENDING
    assert record.last_error_code == "subscriber_failed"
    assert record.attempt_count == 1
    assert "sensitive" not in record.last_error_code

    UserSessionRevocationEvent.objects.filter(event_id=record.event_id).update(
        next_attempt_at=timezone.now() - timedelta(seconds=1)
    )
    calls = []
    monkeypatch.setattr(
        bus,
        "publish_sync_strict",
        lambda *args, **kwargs: calls.append((args, kwargs)),
    )
    assert service.dispatch_user_session_revocation(str(record.event_id))["status"] == "delivered"
    assert service.dispatch_user_session_revocation(str(record.event_id)) == {"status": "idle"}
    assert len(calls) == 1


def test_expired_delivery_lease_is_recovered(monkeypatch):
    """投递租约过期后事实应可被重新领取并投递成功。"""
    record = _event(user_id=48)
    UserSessionRevocationEvent.objects.filter(event_id=record.event_id).update(
        status=UserSessionRevocationEvent.STATUS_DELIVERING,
        lease_expires_at=timezone.now() - timedelta(seconds=1),
    )
    from src.apps.plugin.core.event_bus import EventBus

    bus = EventBus()
    monkeypatch.setattr(bus, "get_subscribers", lambda event_name: [object()])
    monkeypatch.setattr(bus, "publish_sync_strict", lambda *args, **kwargs: None)

    assert service.dispatch_pending_user_session_revocations(limit=1)["delivered"] == 1
    record.refresh_from_db()
    assert record.status == UserSessionRevocationEvent.STATUS_DELIVERED
    assert record.attempt_count == 1


@pytest.mark.parametrize(
    ("kwargs", "message"),
    [
        ({"user_id": True, "reason": "logout"}, "user_id"),
        ({"user_id": 1, "reason": "bogus_reason"}, "reason"),
        ({"user_id": 1, "reason": "logout", "idempotency_key": "bad\nkey"}, "idempotency"),
    ],
)
def test_revocation_fact_rejects_invalid_internal_contract(kwargs, message):
    """内部契约校验应拒绝非法用户标识、原因与幂等键。"""
    with pytest.raises(ValueError, match=message):
        service.record_user_sessions_revoked(**kwargs)


def _aged_event(
    *,
    user_id: int,
    reason: str = "logout",
    age_days: int,
    status: str = UserSessionRevocationEvent.STATUS_PENDING,
) -> UserSessionRevocationEvent:
    """构造指定年龄的撤销事实，用于人工收敛终态测试。"""
    occurred_at = timezone.now() - timedelta(days=age_days)
    return UserSessionRevocationEvent.objects.create(
        event_id=uuid.uuid4(),
        user_id=user_id,
        reason=reason,
        idempotency_key=f"test:{uuid.uuid4()}",
        occurred_at=occurred_at,
        status=status,
        next_attempt_at=occurred_at,
    )


def test_discard_stale_facts_marks_old_pending_as_terminal_ignoring_fresh():
    """超龄 pending 事实应收敛为终态，未超龄与其他状态不受影响。"""
    stale = _aged_event(user_id=60, age_days=30)
    stale_disable = _aged_event(user_id=61, reason="disable", age_days=10)
    fresh = _aged_event(user_id=62, age_days=0)
    delivering = _aged_event(
        user_id=63,
        age_days=30,
        status=UserSessionRevocationEvent.STATUS_DELIVERING,
    )
    delivered = _aged_event(
        user_id=64,
        age_days=30,
        status=UserSessionRevocationEvent.STATUS_DELIVERED,
    )

    assert service.discard_stale_user_session_revocations(older_than_days=7) == {
        "discarded": 2,
    }
    stale.refresh_from_db()
    stale_disable.refresh_from_db()
    assert stale.status == UserSessionRevocationEvent.STATUS_DISCARDED
    assert stale.last_error_code == service.DISCARD_ERROR_CODE
    assert stale.lease_expires_at is None
    assert stale_disable.status == UserSessionRevocationEvent.STATUS_DISCARDED
    # 未超龄的 pending 与 delivering/delivered 事实不受影响
    fresh.refresh_from_db()
    delivering.refresh_from_db()
    delivered.refresh_from_db()
    assert fresh.status == UserSessionRevocationEvent.STATUS_PENDING
    assert delivering.status == UserSessionRevocationEvent.STATUS_DELIVERING
    assert delivered.status == UserSessionRevocationEvent.STATUS_DELIVERED


def test_discard_stale_facts_is_idempotent_and_stops_scheduler_catchup(monkeypatch):
    """丢弃操作应幂等，且收敛后不再被调度补偿重新入队。"""
    _aged_event(user_id=65, age_days=20)
    assert service.discard_stale_user_session_revocations(older_than_days=1) == {
        "discarded": 1,
    }
    assert service.discard_stale_user_session_revocations(older_than_days=1) == {
        "discarded": 0,
    }

    queued = []
    monkeypatch.setattr(
        service,
        "enqueue_user_session_revocation",
        lambda event_id: queued.append(event_id) or {"status": "queued"},
    )
    assert service.enqueue_pending_user_session_revocations(limit=10) == {
        "queued": 0,
        "deferred": 0,
    }
    assert queued == []


def test_discard_stale_facts_rejects_invalid_age():
    """丢弃年龄参数为负值或非整数时应直接报错。"""
    with pytest.raises(ValueError, match="older_than_days"):
        service.discard_stale_user_session_revocations(older_than_days=-1)
    with pytest.raises(ValueError, match="older_than_days"):
        service.discard_stale_user_session_revocations(older_than_days="7")


def test_discard_command_dry_run_does_not_write_then_marks_terminal():
    """管理命令 --dry-run 只统计不落库，正式执行后标记终态。"""
    from io import StringIO
    from django.core.management import call_command, CommandError

    _aged_event(user_id=66, age_days=15)

    out = StringIO()
    call_command(
        "discard_stale_session_revocations", "--days", "7", "--dry-run", stdout=out
    )
    assert "命中 1 条" in out.getvalue()
    assert UserSessionRevocationEvent.objects.filter(
        status=UserSessionRevocationEvent.STATUS_DISCARDED
    ).count() == 0

    out = StringIO()
    call_command("discard_stale_session_revocations", "--days", "7", stdout=out)
    assert "已把 1 条" in out.getvalue()
    assert UserSessionRevocationEvent.objects.filter(
        user_id=66, status=UserSessionRevocationEvent.STATUS_DISCARDED
    ).exists()

    with pytest.raises(CommandError, match="days"):
        call_command("discard_stale_session_revocations", "--days", "-1")


def _event(*, user_id: int, reason: str = "logout") -> UserSessionRevocationEvent:
    """构造一条已到期待投递的撤销事实。"""
    now = timezone.now()
    return UserSessionRevocationEvent.objects.create(
        event_id=uuid.uuid4(),
        user_id=user_id,
        reason=reason,
        idempotency_key=f"test:{uuid.uuid4()}",
        occurred_at=now,
        next_attempt_at=now - timedelta(seconds=1),
    )
