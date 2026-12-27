"""``guard.*`` 域事件发布。"""
from __future__ import annotations

from uuid import uuid4

from django.db import transaction

from src.apps.core.contracts.events import DomainEvent
from src.apps.core.guard.contracts import GuardEventPayload, GuardKindSpec, Risk, ScopeRef
from src.apps.core.events.bus import default_event_bus
from src.util.logger import Log


def publish_guard_event(
    event_type: str,
    *,
    guard_id: str,
    subsystem: str,
    kind: GuardKindSpec,
    scope: ScopeRef | None,
    risk: Risk,
    status: str,
    revision: int,
    actor_user_id: int | None,
    requester_user_id: int | None,
    recipients: tuple[int, ...] = (),
    summary: str = "",
    link: str = "",
    stage_index: int | None = None,
    headline: str = "",
) -> None:
    """在事务提交后发布 Guard 事件。"""
    if not event_type.startswith("guard."):
        raise ValueError("Guard 事件类型必须以 guard. 开头")
    payload = GuardEventPayload(
        guard_id=str(guard_id),
        subsystem=subsystem,
        kind_id=kind.id,
        kind_owner=kind.owner,
        scope=scope,
        risk=risk,
        status=status,
        revision=int(revision),
        stage_index=stage_index,
        actor_user_id=actor_user_id,
        requester_user_id=requester_user_id,
        recipients_hint=tuple(int(item) for item in recipients),
        summary=str(summary)[:255],
        link=str(link)[:500],
        headline=str(headline or "")[:255],
    )
    def _publish() -> None:
        """事务提交后构造域事件并经事件总线与实时通道双路发布。"""
        event_id = str(uuid4())
        event = DomainEvent(
            event_id=event_id,
            event_type=event_type,
            occurred_at=_now(),
            actor=None,
            payload=payload,
            aggregate_type="guard",
            aggregate_id=str(guard_id),
            idempotency_key=f"{guard_id}:{revision}:{event_type}:{event_id}",
        )
        try:
            default_event_bus.publish(event)
        except Exception as exc:
            Log.warning(f"发布 Guard 事件失败: {event_type} {guard_id}: {exc}")
        try:
            _publish_realtime(payload)
        except Exception as exc:
            Log.warning(f"Guard 实时推送失败: {event_type} {guard_id}: {exc}")

    transaction.on_commit(_publish)


def _publish_realtime(payload: GuardEventPayload) -> None:
    """把状态变化推给相关用户的 Guard 实时组（只下行）。"""
    from src.apps.core.guard.consumer import GUARD_USER_GROUP_PREFIX
    from src.apps.core.realtime.channels_adapter import default_channels_node_adapter

    recipients = set(payload.recipients_hint)
    if payload.requester_user_id is not None:
        recipients.add(int(payload.requester_user_id))
    if not recipients:
        return
    event = {
        "guard_id": payload.guard_id,
        "subsystem": payload.subsystem,
        "kind_id": payload.kind_id,
        "status": payload.status,
        "risk": int(payload.risk),
        "revision": int(payload.revision),
        "stage_index": payload.stage_index,
        "summary": payload.summary,
    }
    for user_id in recipients:
        default_channels_node_adapter.send_to_group_sync(
            f"{GUARD_USER_GROUP_PREFIX}{int(user_id)}",
            {"type": "guard.event", "data": event},
        )


def _now():
    """返回当前时间，独立函数便于测试替换。"""
    from django.utils import timezone

    return timezone.now()
