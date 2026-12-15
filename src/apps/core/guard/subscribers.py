"""Guard 事件到消息中心的通知订阅。

Guard 只发布域事件；本模块把事件映射为 ``NotificationRequest``，由消息中心
负责站内信、邮件与 IM 渠道。订阅在 ``GuardAppConfig.ready()`` 中显式注册。
"""
from __future__ import annotations

from src.apps.core.contracts.events import DomainEvent
from src.apps.core.contracts.notifications import NotificationRequest
from src.apps.core.events.bus import default_event_bus
from src.apps.core.guard.contracts import GuardEventPayload
from src.apps.core.guard.presentation import render_headline_text
from src.util.logger import Log

_SOURCE = "guard"

# 事件 -> (模板 key, 级别)
_TEMPLATES: dict[str, tuple[str, str]] = {
    "guard.requested": ("guard.requested", "info"),
    "guard.stage_activated": ("guard.stage_activated", "info"),
    "guard.confirmation_required": ("guard.confirmation_required", "warning"),
    "guard.decided": ("guard.decided", "success"),
    "guard.changes_requested": ("guard.changes_requested", "warning"),
    "guard.withdrawn": ("guard.withdrawn", "info"),
    "guard.cancelled": ("guard.cancelled", "info"),
    "guard.expired": ("guard.expired", "warning"),
    "guard.invalidated": ("guard.invalidated", "warning"),
    "guard.dispatched": ("guard.dispatched", "info"),
    "guard.executed": ("guard.executed", "success"),
    "guard.failed": ("guard.failed", "error"),
    "guard.nudged": ("guard.nudged", "warning"),
    "guard.commented": ("guard.commented", "info"),
    "guard.transferred": ("guard.transferred", "info"),
    "guard.cosigned": ("guard.cosigned", "info"),
    "guard.degraded": ("guard.degraded", "warning"),
    "guard.break_glass": ("guard.break_glass", "error"),
    "guard.errored": ("guard.errored", "error"),
}


def register_guard_notification_subscribers() -> None:
    """注册全部 Guard 事件订阅（幂等）。"""
    for event_type in _TEMPLATES:
        existing = default_event_bus._subscribers.get(event_type, ())
        if any(item is _handle_guard_event for item in existing):
            continue
        default_event_bus.subscribe(event_type, _handle_guard_event)


def _handle_guard_event(event: DomainEvent) -> None:
    """把 Guard 事件投递到消息中心。"""
    payload = event.payload
    if not isinstance(payload, GuardEventPayload):
        Log.warning(f"Guard 事件载荷类型异常: {type(payload).__name__}")
        return
    template = _TEMPLATES.get(event.event_type)
    if template is None:
        return
    template_key, level = template
    recipients = _recipients_for(event.event_type, payload)
    if not recipients:
        return
    correlation_key = ""
    if event.event_type in {
        "guard.requested",
        "guard.stage_activated",
        "guard.nudged",
    }:
        stage = payload.stage_index if payload.stage_index is not None else 0
        correlation_key = f"guard:{payload.guard_id}:stage:{stage}"
    elif event.event_type == "guard.confirmation_required":
        correlation_key = f"guard:{payload.guard_id}:confirm"
    headline_text = payload.headline or render_headline_text(
        payload.kind_id,
        None,
        fallback_summary=payload.summary,
    )
    request = NotificationRequest(
        recipient_user_ids=recipients,
        title=headline_text[:100],
        category="guard",
        level=level,
        source=_SOURCE,
        template_key=template_key,
        link_url=payload.link,
        link_label="查看审批",
        variables={
            "kind_id": payload.kind_id,
            "status": payload.status,
            "risk": int(payload.risk),
            "summary": payload.summary,
            "headline": headline_text,
            "guard_id": payload.guard_id,
            "stage": "" if payload.stage_index is None else payload.stage_index + 1,
        },
        correlation_key=correlation_key,
    )
    try:
        from src.apps.message.services.notification_service import NotificationService

        NotificationService.send_notification_request(request)
    except Exception as exc:
        Log.warning(f"Guard 事件通知投递失败: {event.event_type} {payload.guard_id}: {exc}")


def _recipients_for(event_type: str, payload: GuardEventPayload) -> tuple[int, ...]:
    """按事件类型计算收件人。"""
    if event_type in {"guard.requested", "guard.stage_activated", "guard.confirmation_required", "guard.nudged"}:
        return payload.recipients_hint
    if event_type == "guard.degraded":
        return _users_with_permission("guard.review_degraded")
    if event_type == "guard.break_glass":
        return _users_with_role("super_admin")
    if event_type == "guard.failed":
        result = set(payload.recipients_hint)
        if payload.requester_user_id is not None:
            result.add(payload.requester_user_id)
        result.update(_users_with_permission("guard.history.read_all"))
        return tuple(sorted(result))
    if payload.requester_user_id is not None:
        return (payload.requester_user_id,)
    return payload.recipients_hint


def _users_with_role(role_key: str) -> tuple[int, ...]:
    """查询角色下的启用用户。"""
    from src.apps.core.guard.services.identity import users_with_role

    return tuple(sorted(users_with_role(role_key)))


def _users_with_permission(permission_code: str) -> tuple[int, ...]:
    """查询拥有权限码的启用用户。"""
    from src.apps.core.guard.services.identity import users_with_permission

    return tuple(sorted(users_with_permission(permission_code)))
