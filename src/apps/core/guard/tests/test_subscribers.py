"""Guard 事件到消息中心的通知订阅测试。"""
from __future__ import annotations

from dataclasses import replace

import pytest
from django.utils import timezone

from src.apps.core.contracts.events import DomainEvent
from src.apps.core.contracts.notifications import NotificationRequest
from src.apps.core.guard import subscribers
from src.apps.core.guard.contracts import GuardEventPayload, Risk
from src.apps.core.guard.subscribers import (
    _handle_guard_event,
    _TEMPLATES,
    register_guard_notification_subscribers,
)
from src.apps.core.events.bus import default_event_bus

_BASE = GuardEventPayload(
    guard_id="guard-1",
    subsystem="confirm",
    kind_id="demo.action",
    kind_owner="guard",
    scope=None,
    risk=Risk.HIGH,
    status="pending",
    revision=1,
    stage_index=None,
    actor_user_id=None,
    requester_user_id=None,
    recipients_hint=(),
    summary="执行演示操作",
    link="/guard?confirmation=guard-1",
)


def _payload(**overrides: object) -> GuardEventPayload:
    """构造事件载荷。"""
    return replace(_BASE, **overrides)


def _event(event_type: str, payload: object) -> DomainEvent:
    """构造域事件。"""
    return DomainEvent(
        event_id="event-1",
        event_type=event_type,
        occurred_at=timezone.now(),
        actor=None,
        payload=payload,
    )


def _capture(monkeypatch) -> list[NotificationRequest]:
    """拦截消息中心投递。"""
    from src.apps.message.services.notification_service import NotificationService

    captured: list[NotificationRequest] = []
    monkeypatch.setattr(
        NotificationService,
        "send_notification_request",
        staticmethod(lambda request: captured.append(request)),
    )
    return captured


def test_subscription_registration_is_idempotent() -> None:
    """重复注册不会堆积同一处理器。"""
    register_guard_notification_subscribers()
    register_guard_notification_subscribers()

    for event_type in _TEMPLATES:
        handlers = default_event_bus._subscribers.get(event_type, ())
        assert sum(1 for item in handlers if item is _handle_guard_event) == 1


def test_confirmation_required_uses_recipients_and_correlation(monkeypatch) -> None:
    """需要确认的事件投递给持有人并带确认维度相关键。"""
    captured = _capture(monkeypatch)
    payload = _payload(recipients_hint=(7, 8), requester_user_id=99)

    _handle_guard_event(_event("guard.confirmation_required", payload))

    assert len(captured) == 1
    request = captured[0]
    assert request.recipient_user_ids == (7, 8)
    assert request.template_key == "guard.confirmation_required"
    assert request.level == "warning"
    assert request.correlation_key == "guard:guard-1:confirm"
    assert request.link_url == "/guard?confirmation=guard-1"
    assert request.variables["summary"] == "执行演示操作"
    assert request.variables["risk"] == int(Risk.HIGH)


@pytest.mark.parametrize("event_type", ["guard.requested", "guard.stage_activated", "guard.nudged"])
def test_stage_events_share_stage_correlation(event_type: str, monkeypatch) -> None:
    """阶段类事件按阶段号生成相关键。"""
    captured = _capture(monkeypatch)

    _handle_guard_event(
        _event(event_type, _payload(recipients_hint=(3,), stage_index=1))
    )

    assert captured[0].correlation_key == "guard:guard-1:stage:1"
    assert captured[0].variables["stage"] == 2


def test_default_event_targets_requester(monkeypatch) -> None:
    """普通状态事件默认发给发起人。"""
    captured = _capture(monkeypatch)

    _handle_guard_event(_event("guard.decided", _payload(requester_user_id=5)))

    assert captured[0].recipient_user_ids == (5,)
    assert captured[0].correlation_key == ""


def test_failed_event_includes_history_readers(monkeypatch) -> None:
    """失败事件同时通知发起人与全量历史读者。"""
    captured = _capture(monkeypatch)
    monkeypatch.setattr(
        subscribers, "_users_with_permission", lambda code: (1, 5)
    )
    payload = _payload(recipients_hint=(2,), requester_user_id=5)

    _handle_guard_event(_event("guard.failed", payload))

    assert captured[0].recipient_user_ids == (1, 2, 5)
    assert captured[0].level == "error"


def test_degraded_and_break_glass_use_role_lookups(monkeypatch) -> None:
    """降级通知发给专项权限持有人，紧急审批发给超管。"""
    captured = _capture(monkeypatch)
    monkeypatch.setattr(
        subscribers, "_users_with_permission", lambda code: (11,) if code == "guard.review_degraded" else ()
    )
    monkeypatch.setattr(
        subscribers, "_users_with_role", lambda role: (21,) if role == "super_admin" else ()
    )

    _handle_guard_event(_event("guard.degraded", _payload()))
    _handle_guard_event(_event("guard.break_glass", _payload()))

    assert captured[0].recipient_user_ids == (11,)
    assert captured[1].recipient_user_ids == (21,)


def test_empty_recipients_skips_delivery(monkeypatch) -> None:
    """没有收件人时不投递。"""
    captured = _capture(monkeypatch)

    _handle_guard_event(_event("guard.decided", _payload()))

    assert captured == []


def test_non_guard_payload_is_ignored(monkeypatch) -> None:
    """载荷类型不符时直接忽略。"""
    captured = _capture(monkeypatch)

    _handle_guard_event(_event("guard.decided", object()))

    assert captured == []


def test_unknown_event_is_ignored(monkeypatch) -> None:
    """未登记模板的事件不投递。"""
    captured = _capture(monkeypatch)

    _handle_guard_event(_event("guard.unknown", _payload(requester_user_id=1)))

    assert captured == []


def test_delivery_failure_is_swallowed(monkeypatch) -> None:
    """消息中心异常不得影响 Guard 主流程。"""
    from src.apps.message.services.notification_service import NotificationService

    def _raise(request: NotificationRequest) -> None:
        """假发送函数：恒抛异常，模拟消息中心故障。"""
        raise RuntimeError("message center down")

    monkeypatch.setattr(
        NotificationService, "send_notification_request", staticmethod(_raise)
    )

    _handle_guard_event(_event("guard.decided", _payload(requester_user_id=1)))


def test_identity_lookup_wrappers(monkeypatch) -> None:
    """角色与权限查询包装器返回排序后的用户。"""
    from src.apps.core.guard.services import identity

    monkeypatch.setattr(identity, "users_with_role", lambda role: {3, 1})
    monkeypatch.setattr(identity, "users_with_permission", lambda code: {9, 4})

    assert subscribers._users_with_role("super_admin") == (1, 3)
    assert subscribers._users_with_permission("guard.history.read_all") == (4, 9)
