"""Guard worker 入口与周期任务的参数校验、入队与摘要测试。"""
from __future__ import annotations

import uuid

import pytest
from django.utils import timezone

from src.apps.core.contracts.notifications import NotificationRequest
from src.apps.core.guard import tasks
from src.apps.core.guard.models import (
    GuardDecisionLog,
    GuardGrant,
    GuardGrantHit,
    GuardOutbox,
)
from src.apps.workers.task_queue import TaskQueue

pytestmark = pytest.mark.django_db


def test_assess_handler_requires_request_id() -> None:
    """缺少 request_id 时不进入评估流程。"""
    assert tasks.handle_guard_assess({}) == {
        "status": "invalid",
        "reason": "missing_request_id",
    }


def test_assess_handler_delegates(monkeypatch) -> None:
    """携带 request_id 时委托评估服务。"""
    from src.apps.core.guard.services import assessing

    monkeypatch.setattr(
        assessing, "complete_assessing_request", lambda request_id: {"id": request_id}
    )

    assert tasks.handle_guard_assess({"request_id": "r-1"}) == {"id": "r-1"}


def test_outbox_dispatch_handler_validates_payload(monkeypatch) -> None:
    """outbox 派发拒绝非对象与未知字段，并限制批量上限。"""
    with pytest.raises(ValueError):
        tasks.handle_outbox_dispatch([])  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        tasks.handle_outbox_dispatch({"unknown": 1})

    captured: list[int] = []
    monkeypatch.setattr(
        tasks, "dispatch_due", lambda limit: captured.append(limit) or {"claimed": 0}
    )
    tasks.handle_outbox_dispatch({"limit": 1000})
    assert captured == [100]


def test_inbox_reconcile_handler_validates_payload(monkeypatch) -> None:
    """待办校对任务拒绝畸形载荷并把上限收敛到 2000。"""
    from src.apps.core.guard.approval import inbox

    with pytest.raises(ValueError):
        tasks.handle_inbox_reconcile("bad")  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        tasks.handle_inbox_reconcile({"limit": 1, "extra": 2})

    captured: list[int] = []
    monkeypatch.setattr(
        inbox, "reconcile_inbox", lambda limit: captured.append(limit) or {"ok": 1}
    )
    tasks.handle_inbox_reconcile({"limit": 5000})
    assert captured == [2000]


def test_invalidation_sweep_handler_validates_payload(monkeypatch) -> None:
    """失效扫描任务拒绝畸形载荷并把上限收敛到 500。"""
    with pytest.raises(ValueError):
        tasks.handle_invalidation_sweep(None)  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        tasks.handle_invalidation_sweep({"limit": 1, "extra": 2})

    captured: list[int] = []
    monkeypatch.setattr(
        tasks,
        "run_invalidation_sweep",
        lambda limit: captured.append(limit) or {"scanned": 0},
    )
    tasks.handle_invalidation_sweep({"limit": 900})
    assert captured == [500]


def test_confirmation_expire_handler_validates_payload(monkeypatch) -> None:
    """确认过期任务拒绝畸形载荷并把上限收敛到 1000。"""
    with pytest.raises(ValueError):
        tasks.handle_confirmation_expire([])  # type: ignore[arg-type]
    with pytest.raises(ValueError):
        tasks.handle_confirmation_expire({"limit": 1, "extra": 2})

    captured: list[int] = []
    monkeypatch.setattr(
        tasks,
        "run_confirmation_expiry_sweep",
        lambda limit: captured.append(limit) or {"expired": 0},
    )
    tasks.handle_confirmation_expire({"limit": 5000})
    assert captured == [1000]


def test_enqueue_outbox_dispatch_skips_without_due_tasks() -> None:
    """没有到期任务时不产生 worker 任务。"""
    assert tasks.enqueue_outbox_dispatch() is None


def test_enqueue_outbox_dispatch_enqueues_due_task(monkeypatch) -> None:
    """存在到期任务时按 30 秒窗口幂等入队。"""
    GuardOutbox.objects.create(
        guard_id=uuid.uuid4(),
        kind_id="demo.action",
        action="execute",
        payload_hash="a" * 64,
        revision=1,
        next_attempt_at=timezone.now(),
    )
    captured: list[dict[str, object]] = []
    monkeypatch.setattr(
        TaskQueue,
        "enqueue",
        staticmethod(lambda **kwargs: captured.append(kwargs) or "task-1"),
    )

    assert tasks.enqueue_outbox_dispatch(limit=7) == "task-1"
    assert captured[0]["task_type"] == "guard.outbox.dispatch"
    assert captured[0]["payload"] == {"limit": 7}


def test_enqueue_inbox_reconcile(monkeypatch) -> None:
    """待办校对任务使用 10 分钟窗口幂等键。"""
    captured: list[dict[str, object]] = []
    monkeypatch.setattr(
        TaskQueue,
        "enqueue",
        staticmethod(lambda **kwargs: captured.append(kwargs) or "task-2"),
    )

    assert tasks.enqueue_inbox_reconcile() == "task-2"
    assert captured[0]["task_type"] == "guard.inbox.reconcile"


def test_daily_digest_without_recipients(monkeypatch) -> None:
    """没有摘要收件人时不投递。"""
    monkeypatch.setattr(tasks, "_users_with_permission", lambda code: ())

    assert tasks.run_daily_digest() == {
        "hits": 0,
        "auto_passes": 0,
        "delivered": 0,
    }


def test_daily_digest_includes_grant_issuers(monkeypatch) -> None:
    """摘要包含预授权命中次数并把发放人纳入收件人。"""
    from src.apps.message.services.notification_service import NotificationService

    grant = GuardGrant.objects.create(kind_id="demo.action", issued_by=7, max_risk=3)
    decision = GuardDecisionLog.objects.create(
        kind_id="demo.action", payload_hash="b" * 64
    )
    GuardGrantHit.objects.create(
        grant=grant, decision_log=decision, payload_hash="b" * 64
    )
    monkeypatch.setattr(tasks, "_users_with_permission", lambda code: (1,))
    captured: list[NotificationRequest] = []
    monkeypatch.setattr(
        NotificationService,
        "send_notification_request",
        staticmethod(lambda request: captured.append(request)),
    )

    result = tasks.run_daily_digest()

    assert result == {"hits": 1, "auto_passes": 0, "delivered": 2}
    assert captured[0].recipient_user_ids == (1, 7)
    assert "用户 7 发放的预授权命中 1 次" in captured[0].content


def test_escalation_sweep_without_stages() -> None:
    """没有活动阶段时不产生升级。"""
    assert tasks.run_escalation_sweep() == {"scanned": 0, "escalated": 0}
