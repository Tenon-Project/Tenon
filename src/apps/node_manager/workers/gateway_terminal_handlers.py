"""Go Gateway 终端会话与高危命令拦截事件处理器。"""
from __future__ import annotations

from typing import Any

from django.utils import timezone

from src.util.logger import Log


def _extract_ip(raw_addr: str) -> str:
    text = str(raw_addr or "").strip()
    if not text:
        return ""
    if text.startswith("[") and "]" in text:
        return text[1 : text.index("]")]
    if text.count(":") == 1:
        return text.split(":", 1)[0]
    return text


def _safe_int(value: Any, default: int = 0) -> int:
    try:
        return int(value) if value not in (None, "") else default
    except (TypeError, ValueError):
        return default


def _publish_plugin_event(event_name: str, payload: dict[str, Any]) -> None:
    try:
        from src.apps.plugin.core.event_bus import EventBus
        EventBus().publish_sync(event_name, payload)
    except Exception as exc:
        Log.warning(f"[GatewayEvents] 发布插件事件失败 name={event_name}: {exc}")


def handle_terminal_session_created(node_uuid: str, payload: dict[str, Any]) -> None:
    from src.apps.node_manager.models import Node, Node_TerminalRecord

    resolved_uuid = str(node_uuid or payload.get("node_uuid") or "").strip()
    session_id = str(payload.get("session_id") or "").strip()
    user_id = _safe_int(payload.get("user_id"), default=0)
    if not resolved_uuid or not session_id or not user_id:
        return
    if not Node.objects.filter(uuid=resolved_uuid).exists():
        return
    Node_TerminalRecord.objects.get_or_create(
        session_id=session_id[:100],
        defaults={
            "user_id": user_id,
            "node_id": resolved_uuid,
            "user_ip_address": _extract_ip(str(payload.get("client_ip") or "")) or "127.0.0.1",
        },
    )
    _publish_plugin_event("terminal.session_created", {
        "node_uuid": resolved_uuid,
        "session_id": session_id,
        "user_id": user_id,
    })


def handle_terminal_session_closed(node_uuid: str, payload: dict[str, Any]) -> None:
    from src.apps.core.audit.publisher import default_audit_publisher
    from src.apps.node_manager.models import Node, Node_TerminalRecord

    resolved_uuid = str(node_uuid or payload.get("node_uuid") or "").strip()
    session_id = str(payload.get("session_id") or "").strip()
    user_id = _safe_int(payload.get("user_id"), default=0)
    node = Node.objects.filter(uuid=resolved_uuid).first()
    if node is not None and session_id and user_id:
        Node_TerminalRecord.objects.get_or_create(
            session_id=session_id[:100],
            defaults={"user_id": user_id, "node": node, "user_ip_address": "127.0.0.1"},
        )
    if session_id:
        default_audit_publisher.write(
            action_id="node_manager.terminal_session_closed",
            actor=user_id or None,
            node=node,
            target_type="node_terminal_session",
            target_id=session_id,
            related_node_uuid=resolved_uuid,
            content=f"节点终端会话结束: {session_id}",
            payload={
                "session_id": session_id,
                "cast_path": str(payload.get("cast_path") or ""),
                "duration_seconds": payload.get("duration_seconds"),
                "reason": str(payload.get("reason") or ""),
            },
            idempotency_key=f"terminal-closed:{resolved_uuid}:{session_id}",
        )
        _publish_plugin_event("terminal.session_closed", {
            "node_uuid": resolved_uuid,
            "session_id": session_id,
            "user_id": user_id,
        })


def handle_terminal_command_blocked(node_uuid: str, payload: dict[str, Any]) -> None:
    from src.apps.core.audit.publisher import default_audit_publisher
    from src.apps.node_manager.models import Node, Node_Event

    resolved_uuid = str(node_uuid or payload.get("node_uuid") or "").strip()
    session_id = str(payload.get("session_id") or "").strip()
    user_id = _safe_int(payload.get("user_id"), default=0)
    pattern = str(payload.get("pattern") or "")
    node = Node.objects.filter(uuid=resolved_uuid).first()
    if node is not None:
        Node_Event.objects.create(
            node=node,
            type="终端高危命令拦截",
            description=f"会话 {session_id} 命中审计规则 {pattern}"[:512],
            level="Warning",
            end_time=timezone.now(),
        )
    default_audit_publisher.write(
        action_id="node_manager.terminal_command_blocked",
        actor=user_id or None,
        node=node,
        target_type="node_terminal_session",
        target_id=session_id or resolved_uuid,
        related_node_uuid=resolved_uuid,
        content=f"拦截高危终端命令规则: {pattern}",
        payload={"session_id": session_id, "pattern": pattern, "username": str(payload.get("username") or "")},
    )
