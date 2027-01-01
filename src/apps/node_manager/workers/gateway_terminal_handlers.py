"""Go Gateway 终端会话与高危命令拦截事件处理器。"""
from __future__ import annotations

import uuid
import ipaddress
from datetime import timedelta
from typing import Any

from django.db import transaction
from django.db.models import Q
from django.utils import timezone

from src.util.logger import Log


def _extract_ip(raw_addr: str) -> str:
    """从带端口或 IPv6 方括号的地址串中提取纯 IP；空串返回空串。"""
    text = str(raw_addr or "").strip()
    if not text:
        return ""
    if text.startswith("[") and "]" in text:
        return text[1 : text.index("]")]
    if text.count(":") == 1:
        return text.split(":", 1)[0]
    return text


def _safe_int(value: Any, default: int = 0) -> int:
    """把值安全转为整数；None、空串或转换失败时返回默认值。"""
    try:
        return int(value) if value not in (None, "") else default
    except (TypeError, ValueError):
        return default


def _publish_plugin_event(
    event_name: str,
    payload: dict[str, Any],
    *,
    raise_on_error: bool = False,
) -> None:
    """向事件总线发布插件事件；默认失败只告警不抛出。

    Args:
        event_name: 事件名。
        payload: 事件载荷。
        raise_on_error: 为 True 时发布失败向上抛出异常。
    """
    try:
        from src.apps.plugin.core.event_bus import EventBus
        EventBus().publish_sync(event_name, payload, raise_on_error=raise_on_error)
    except Exception as exc:
        if raise_on_error:
            raise
        Log.warning(f"[GatewayEvents] 发布插件事件失败 name={event_name}: {exc}")


def _lifecycle_record(node_uuid: str,session_id: str,user_id: int,*,closed: bool,client_ip: str=""):
    """Resolve the exact ownership, serialize same-node lifecycle creation."""
    from src.apps.node_manager.models import Node,Node_TerminalRecord
    from src.apps.user_manager.models import User
    if not node_uuid or not session_id or len(session_id)>100 or user_id<=0:
        return None,None,False
    try:node_uuid=str(uuid.UUID(node_uuid))
    except (TypeError,ValueError):return None,None,False
    try:client_ip=str(ipaddress.ip_address(client_ip))
    except ValueError:client_ip="127.0.0.1"
    with transaction.atomic():
        node=Node.objects.select_for_update().filter(uuid=node_uuid).first()
        if node is None or not User.objects.filter(pk=user_id).exists():
            return None,None,False
        records=list(Node_TerminalRecord.objects.filter(node=node,session_id=session_id)[:2])
        if len(records)>1 or records and records[0].user_id!=user_id:
            Log.warning("[GatewayEvents] rejected inconsistent terminal session ownership")
            return None,None,False
        now=timezone.now()
        if not records:
            record=Node_TerminalRecord.objects.create(node=node,user_id=user_id,session_id=session_id,
                user_ip_address=client_ip or "127.0.0.1",opened_at=None if closed else now,
                ended_at=now if closed else None)
            return node,record,True
        record=records[0]
        if closed and record.ended_at is None:
            record.ended_at=now
            record.save(update_fields=["ended_at"])
            return node,record,True
        if not closed and record.opened_at is None and not any((
                record.ended_at,record.close_event_dispatched_at,record.close_audit_written_at,
                record.close_event_dispatch_claimed_at)):
            record.opened_at=now
            record.save(update_fields=["opened_at"])
            return node,record,True
        return node,record,False


def _notify_terminal_tree(node_uuid: str) -> None:
    from src.apps.node_manager.services.terminal_audit_live import publish_terminal_lifecycle
    transaction.on_commit(lambda:publish_terminal_lifecycle(node_uuid))


def handle_terminal_session_created(node_uuid: str, payload: dict[str, Any]) -> None:
    """处理终端会话创建事件：确保终端记录存在并发布插件事件。

    Args:
        node_uuid: 节点 UUID，为空时从 payload 的 node_uuid 字段解析。
        payload: 创建事件载荷（session_id、user_id、client_ip）。
    """
    resolved_uuid = str(node_uuid or payload.get("node_uuid") or "").strip()
    session_id = str(payload.get("session_id") or "").strip()
    user_id = _safe_int(payload.get("user_id"), default=0)
    node,record,changed=_lifecycle_record(resolved_uuid,session_id,user_id,closed=False,
        client_ip=_extract_ip(str(payload.get("client_ip") or "")))
    if record is None:
        return
    if record.ended_at or record.close_event_dispatched_at or record.close_audit_written_at:
        return  # creation replay arriving after close never reopens the session
    if changed:
        _notify_terminal_tree(str(node.uuid))
    _publish_plugin_event("terminal.session_created", {
        "node_uuid": resolved_uuid,
        "session_id": session_id,
        "user_id": user_id,
    })


def handle_terminal_session_closed(node_uuid: str, payload: dict[str, Any]) -> None:
    """处理终端会话关闭事件：落审计、发布关闭事件，并以派发租约保证只派发一次。

    Args:
        node_uuid: 节点 UUID，为空时从 payload 的 node_uuid 字段解析。
        payload: 关闭事件载荷（session_id、user_id、cast_path、duration_seconds、reason 等）。

    Raises:
        RuntimeError: 关闭事件派发租约被未过期的在途处理占用时抛出，等待租约到期后重试。
    """
    from src.apps.core.audit.publisher import default_audit_publisher
    from src.apps.node_manager.models import Node, Node_TerminalRecord

    resolved_uuid = str(node_uuid or payload.get("node_uuid") or "").strip()
    session_id = str(payload.get("session_id") or "").strip()
    user_id = _safe_int(payload.get("user_id"), default=0)
    node,terminal_record,changed=_lifecycle_record(resolved_uuid,session_id,user_id,closed=True)
    if terminal_record is None:
        return
    if changed:
        _notify_terminal_tree(str(node.uuid))

    try:
        uuid.UUID(session_id)
    except (AttributeError, TypeError, ValueError):
        pass
    else:
        from src.apps.workers.task_queue import TaskQueue

        TaskQueue.enqueue(
            queue="default",
            task_type="node_manager.terminal_record.archive",
            payload={"node_uuid": resolved_uuid, "session_id": session_id},
            idempotency_key=f"terminal-record-archive:{resolved_uuid}:{session_id}",
        )

    dispatch_started_at = timezone.now()
    stale_claim_before = dispatch_started_at - timedelta(minutes=2)
    claimed = Node_TerminalRecord.objects.filter(
        pk=terminal_record.pk,
        close_event_dispatched_at__isnull=True,
    ).filter(
        Q(close_event_dispatch_claimed_at__isnull=True)
        | Q(close_event_dispatch_claimed_at__lt=stale_claim_before)
    ).update(close_event_dispatch_claimed_at=dispatch_started_at)
    if not claimed:
        if Node_TerminalRecord.objects.filter(
            pk=terminal_record.pk,
            close_event_dispatched_at__isnull=False,
        ).exists():
            return
        raise RuntimeError(f"终端关闭事件仍在处理中，等待租约到期后重试: {session_id}")

    try:
        if terminal_record.close_audit_written_at is None:
            default_audit_publisher.write(
                action_id="node_manager.terminal_session_closed",
                actor=user_id,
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
            Node_TerminalRecord.objects.filter(
                pk=terminal_record.pk,
                close_audit_written_at__isnull=True,
            ).update(close_audit_written_at=timezone.now())
        _publish_plugin_event(
            "terminal.session_closed",
            {
                "event_id": f"terminal-session-closed:{resolved_uuid}:{session_id}",
                "node_uuid": resolved_uuid,
                "session_id": session_id,
                "user_id": user_id,
            },
            raise_on_error=True,
        )
    except Exception:
        Node_TerminalRecord.objects.filter(
            pk=terminal_record.pk,
            close_event_dispatched_at__isnull=True,
        ).update(close_event_dispatch_claimed_at=None)
        raise

    Node_TerminalRecord.objects.filter(
        pk=terminal_record.pk,
        close_event_dispatched_at__isnull=True,
    ).update(
        close_event_dispatch_claimed_at=None,
        close_event_dispatched_at=timezone.now(),
    )


def handle_terminal_command_blocked(node_uuid: str, payload: dict[str, Any]) -> None:
    """处理高危终端命令拦截事件：落节点告警事件与审计日志。

    Args:
        node_uuid: 节点 UUID，为空时从 payload 的 node_uuid 字段解析。
        payload: 拦截事件载荷（session_id、user_id、pattern、username）。
    """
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
