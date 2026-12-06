"""Guard 实时用户通道推送测试。"""
from __future__ import annotations

from dataclasses import replace
from unittest.mock import patch

import pytest

from src.apps.core.guard.contracts import (
    GuardEventPayload,
    GuardKindSpec,
    Risk,
    ScopeRef,
)
from src.apps.core.guard.services.events import _publish_realtime, publish_guard_event


def _payload(**overrides: object) -> GuardEventPayload:
    """构造事件载荷。"""
    base = GuardEventPayload(
        guard_id="11111111-1111-1111-1111-111111111111",
        subsystem="approval",
        kind_id="demo.action",
        kind_owner="guard",
        scope=ScopeRef(kind="system", id="demo"),
        risk=Risk.HIGH,
        status="pending",
        revision=2,
        stage_index=0,
        actor_user_id=7,
        requester_user_id=8,
        recipients_hint=(9, 10),
        summary="demo",
        link="/guard?request=11111111-1111-1111-1111-111111111111",
    )
    return replace(base, **overrides)


def _kind() -> GuardKindSpec:
    """构造测试类型。"""

    class Handlers:
        """占位处理器。"""

    return GuardKindSpec(
        id="demo.action",
        owner="guard",
        label_key="guard.kinds.demo",
        payload_schema=None,
        base_risk=Risk.HIGH,
        scope_kind="system",
        assessors=(),
        grant_match_fields=(),
        handlers=Handlers,
    )


def test_realtime_pushes_recipients_and_requester() -> None:
    """状态变化推给收件人与发起人各自用户组。"""
    payload = GuardEventPayload(
        guard_id="11111111-1111-1111-1111-111111111111",
        subsystem="approval",
        kind_id="demo.action",
        kind_owner="guard",
        scope=ScopeRef(kind="system", id="demo"),
        risk=Risk.HIGH,
        status="pending",
        revision=2,
        stage_index=0,
        actor_user_id=7,
        requester_user_id=8,
        recipients_hint=(9, 10),
        summary="demo",
        link="/guard?request=11111111-1111-1111-1111-111111111111",
    )
    with patch(
        "src.apps.core.realtime.channels_adapter.default_channels_node_adapter.send_to_group_sync"
    ) as send:
        _publish_realtime(payload)

    groups = {call.args[0] for call in send.call_args_list}
    assert groups == {
        "guard.user.8",
        "guard.user.9",
        "guard.user.10",
    }
    event = send.call_args_list[0].args[1]
    assert event["type"] == "guard.event"
    assert event["data"]["guard_id"] == payload.guard_id
    assert event["data"]["status"] == "pending"


def test_realtime_skips_without_recipients() -> None:
    """没有收件人时不向任何用户组推送。"""
    with patch(
        "src.apps.core.realtime.channels_adapter.default_channels_node_adapter.send_to_group_sync"
    ) as send:
        _publish_realtime(
            _payload(requester_user_id=None, recipients_hint=())
        )

    send.assert_not_called()


def test_publish_rejects_non_guard_event_type() -> None:
    """非 guard.* 事件类型直接拒绝。"""
    with pytest.raises(ValueError):
        publish_guard_event(
            "other.event",
            guard_id="guard-1",
            subsystem="approval",
            kind=_kind(),
            scope=None,
            risk=Risk.LOW,
            status="pending",
            revision=1,
            actor_user_id=None,
            requester_user_id=None,
        )


@pytest.mark.django_db
def test_publish_runs_after_commit(django_capture_on_commit_callbacks) -> None:
    """事件与实时推送在事务提交后执行一次。"""
    from src.apps.core.events.bus import default_event_bus

    with (
        patch.object(default_event_bus, "publish") as publish,
        patch("src.apps.core.guard.services.events._publish_realtime") as realtime,
        django_capture_on_commit_callbacks(execute=True),
    ):
        publish_guard_event(
            "guard.requested",
            guard_id="guard-1",
            subsystem="approval",
            kind=_kind(),
            scope=None,
            risk=Risk.LOW,
            status="pending",
            revision=1,
            actor_user_id=None,
            requester_user_id=5,
        )

    publish.assert_called_once()
    realtime.assert_called_once()


@pytest.mark.django_db
def test_event_bus_failure_does_not_block_realtime(
    django_capture_on_commit_callbacks,
) -> None:
    """事件总线失败时仍执行实时推送。"""
    from src.apps.core.events.bus import default_event_bus

    with (
        patch.object(default_event_bus, "publish", side_effect=RuntimeError("bus down")),
        patch("src.apps.core.guard.services.events._publish_realtime") as realtime,
        django_capture_on_commit_callbacks(execute=True),
    ):
        publish_guard_event(
            "guard.requested",
            guard_id="guard-1",
            subsystem="approval",
            kind=_kind(),
            scope=None,
            risk=Risk.LOW,
            status="pending",
            revision=1,
            actor_user_id=None,
            requester_user_id=5,
        )

    realtime.assert_called_once()


@pytest.mark.django_db
def test_realtime_failure_is_swallowed(django_capture_on_commit_callbacks) -> None:
    """实时推送失败不得向调用方抛出。"""
    with (
        patch(
            "src.apps.core.guard.services.events._publish_realtime",
            side_effect=RuntimeError("ws down"),
        ),
        django_capture_on_commit_callbacks(execute=True),
    ):
        publish_guard_event(
            "guard.requested",
            guard_id="guard-1",
            subsystem="approval",
            kind=_kind(),
            scope=None,
            risk=Risk.LOW,
            status="pending",
            revision=1,
            actor_user_id=None,
            requester_user_id=5,
        )
