"""MCP 缓存失效 / 事件接线。

四个面：

1. **工具目录缓存**（``mcp:tool_catalog:{epoch}:{subject}:{level}``，300s）：插件
   启用/禁用/卸载（``Plugin`` 模型状态变更）与两端授权变更
   （``UserRoleAssignment`` / ``RolePermissionAssignment`` / ``Role`` /
   ``PermissionCode``）会改变某主体可见工具集合，全部在事务提交后全量
   清档（保守但零假阳性，目录规模小）。
2. **凭据吊销事件**（``api_key.revoke``，来自 core.api_key）：广播到事件
   总线后，此处按主体失效其目录分片（即使 token 已被版本对账/缓存拦住，
   也主动清档避免下一窗口命中旧数据；幂等、失败仅告警）。
3. **工具调用终态事件**（``mcp.tool_call``，本模块发布）：worker 异步执行
   终态（成功/拒绝/失败/超时）后发布，payload 携带 subject/client/工具/
   状态/结果摘要（脱敏）。订阅面 = 本模块的站内信通知（向执行主体送达
   高危工具终态；审计侧不消费——工具调用审计复用宿主 gate 的
   ``AgentToolCall`` 投影与 ``api_key.*`` 管理审计，不重复落）。

信号处理器为**显式注册**（``@receiver`` 装饰器），不是运行时反射扫描；
全部副作用包在 ``transaction.on_commit`` 内，避免回滚事务提前清档。
注：这些 sender 与 ``permission_manager/signals.py`` 同时注册，Django
允许多个 receiver 叠加，互不影响。
"""
from __future__ import annotations

import uuid
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING

from django.db import transaction

from src.apps.mcp.services.catalog import (
    invalidate_all_catalog_cache,
    invalidate_catalog_cache,
)
from src.util.logger import Log

if TYPE_CHECKING:
    from src.apps.core.contracts.events import DomainEvent
    from src.apps.core.events.bus import DomainEventBus

#: 显式声明的接线开关：``ready()`` 调用一次。
_configured = False


class McpEventType:
    """mcp 域事件名常量。"""

    TOOL_CALL = "mcp.tool_call"

    ALL: tuple[str, ...] = (TOOL_CALL,)


@dataclass(frozen=True)
class McpToolCallEvent:
    """``mcp.tool_call`` 事件载荷规范（worker 终态事实，已脱敏）。

    ``result_summary`` 必须是**已脱敏**结果摘要（≤200 字符）——发布路径
    不做二次脱敏（payload 会进订阅者与潜在快照）。
    """

    request_id: str
    client_id: str
    subject_user_id: int
    tool_name: str
    status: str
    error_code: str = ""
    result_summary: str = ""


def publish_tool_call_event(
    *,
    event: McpToolCallEvent,
    occurred_at: datetime | None = None,
) -> None:
    """发布工具调用终态事件（幂等、非关键路径：失败仅告警不抛出）。

    调用方须在数据库提交后（或事务外）调用，避免回滚事务后发出「已完成」
    广播。

    Args:
        event: 已脱敏的工具调用终态事件载荷。
        occurred_at: 可选的事件发生时间；缺省取当前时间。
    """
    from src.apps.core.contracts.events import DomainEvent
    from src.apps.core.events.bus import default_event_bus
    from django.utils import timezone

    try:
        domain_event = DomainEvent(
            event_id=str(uuid.uuid4()),
            event_type=McpEventType.TOOL_CALL,
            occurred_at=occurred_at or timezone.now(),
            actor=None,
            payload={
                "request_id": event.request_id,
                "client_id": event.client_id,
                "subject_user_id": int(event.subject_user_id),
                "tool_name": str(event.tool_name),
                "status": event.status,
                "error_code": str(event.error_code or ""),
                "result_summary": str(event.result_summary or "")[:200],
            },
            aggregate_type="mcp_tool_call",
            aggregate_id=str(event.request_id),
        )
        default_event_bus.publish(domain_event)
    except Exception as exc:  # noqa: BLE001 - 事件是广播副作用，不得阻断终态落库
        Log.warning(f"[mcp] 工具调用事件发布失败 request={event.request_id}: {exc}")


def _on_mcp_tool_call(event: "DomainEvent") -> None:
    """``mcp.tool_call`` 订阅处理器：向执行主体送达终态站内信（尽力而为）。

    设计取舍：外部凭据经 DANGER/SYSTEM 工具**异步**执行（提交即返回
    ``task_id``），主体本人不在 MCP 会话里，终态（成功/拒绝/失败/超时）
    必须送达才能闭环；失败与被拒更是必须可见的安全事件。READ/WRITE 同步
    路径不经 worker，不发本事件，不会刷屏。

    Args:
        event: ``mcp.tool_call`` 域事件对象。
    """
    payload = dict(event.payload) if isinstance(event.payload, dict) else {}
    subject_id = int(payload.get("subject_user_id") or 0)
    if subject_id <= 0:
        return

    status = str(payload.get("status") or "")
    tool_name = str(payload.get("tool_name") or "")
    error_code = str(payload.get("error_code") or "")
    summary = str(payload.get("result_summary") or "")[:200]

    if status in ("ok", "succeeded"):
        title = "MCP 工具执行成功"
        content = f"外部凭据 {payload.get('client_id', '')} 以您本人身份执行工具「{tool_name}」已完成。"
    elif status in ("denied",):
        title = "MCP 工具执行被拒绝"
        content = f"外部凭据 {payload.get('client_id', '')} 请求执行工具「{tool_name}」未通过执行前复核（{error_code or 'denied'}），本次未执行。"
    else:
        title = "MCP 工具执行失败"
        content = f"外部凭据 {payload.get('client_id', '')} 请求执行工具「{tool_name}」终态为 {status}（{error_code or 'failed'}）。"
    if summary:
        content += f" 摘要：{summary}"

    def _run() -> None:
        """向执行主体投递终态站内信，异常仅记录告警。"""
        try:
            from src.apps.message.services.notification_service import NotificationService

            NotificationService.send_message(
                title=title, content=content, recipient_id=subject_id
            )
        except Exception as exc:  # noqa: BLE001 - 通知失败不影响事件链路
            Log.warning(f"[mcp] 工具调用终态通知失败 subject={subject_id}: {exc}")

    # 订阅发生在事件发布线程（worker 上下文，可能无事务或事务已结束）：
    # on_commit 在无事务时立即执行。
    try:
        transaction.on_commit(_run)
    except Exception:  # noqa: BLE001 - 无事务上下文时直接投递
        _run()


def _invalidate_all_after_commit(**_kwargs) -> None:
    """提交后统一全量清理工具目录缓存（对模块级幂等）。

    Args:
        **_kwargs: 信号回调透传的额外参数（忽略）。
    """
    try:
        invalidate_all_catalog_cache()
    except Exception as exc:  # noqa: BLE001 - 清档失败不影响主表写入
        Log.warning(f"[mcp] 目录缓存提交后清档失败（忽略）: {exc}")


def _on_plugin_change(sender, instance, **_kwargs) -> None:
    """处理插件模型变更信号，在事务提交后清理目录缓存。

    Args:
        sender: 触发信号的模型类。
        instance: 变更的插件实例。
        **_kwargs: Django 信号透传参数。
    """
    # 插件创建 / 启停 / 状态刷新 / 卸载都会改动目录形状，统一提交后清档。
    transaction.on_commit(_invalidate_all_after_commit)


def _on_permission_change(sender, instance, **_kwargs) -> None:
    """处理权限模型变更信号，在事务提交后清理目录缓存。

    Args:
        sender: 触发信号的模型类。
        instance: 变更的权限模型实例。
        **_kwargs: Django 信号透传参数。
    """
    transaction.on_commit(_invalidate_all_after_commit)


def _register_model_signals() -> None:
    """显式连接插件与权限相关模型的 ``post_save``/``post_delete`` 信号。"""
    from django.db.models.signals import post_delete, post_save

    from src.apps.permission_manager.models import (
        GroupInheritance,
        GroupPermissionNode,
        PermissionCode,
        PermissionGroup,
        UserGroupMembership,
        UserPermissionNode,
    )
    from src.apps.plugin.models import Plugin

    post_save.connect(_on_plugin_change, sender=Plugin, weak=False)
    post_delete.connect(_on_plugin_change, sender=Plugin, weak=False)

    for _sender in (
        UserGroupMembership,
        UserPermissionNode,
        GroupPermissionNode,
        GroupInheritance,
        PermissionGroup,
        PermissionCode,
    ):
        post_save.connect(_on_permission_change, sender=_sender, weak=False)
        post_delete.connect(_on_permission_change, sender=_sender, weak=False)


def _on_api_key_revoke(event: "DomainEvent") -> None:
    """处理凭据吊销广播：按主体失效其目录分片（尽力而为）。

    Args:
        event: ``api_key.revoke`` 域事件对象。
    """
    payload = dict(event.payload) if isinstance(event.payload, dict) else {}
    client_id = str(payload.get("client_id") or "")
    if not client_id:
        return
    try:
        from src.apps.core.api_key.models import ApiKey
        from django.db import transaction as _tx

        def _run() -> None:
            """查询被吊销凭据关联的主体并清理其目录缓存分片。"""
            key = ApiKey.objects.filter(client_id=client_id).values_list(
                "subject_user_id", flat=True
            ).first()
            if key:
                invalidate_catalog_cache(int(key))

        _tx.on_commit(_run)
    except Exception as exc:  # noqa: BLE001 - 订阅失败仅告警
        Log.warning(f"[mcp] 凭据吊销事件订阅处理失败 client={client_id}: {exc}")


def register_subscribers(bus: "DomainEventBus") -> None:
    """按模块对称装配域事件订阅（保留显式调用点便于核查副作用）。

    Args:
        bus: 目标域事件总线实例。
    """
    from src.apps.core.api_key.services.events import ApiKeyEventType

    bus.subscribe(ApiKeyEventType.REVOKE, _on_api_key_revoke)
    bus.subscribe(McpEventType.TOOL_CALL, _on_mcp_tool_call)


def register() -> None:
    """幂等装配：模型信号 + 事件总线订阅（由 apps/mcp/apps.py.ready() 调用一次）。"""
    global _configured
    if _configured:
        return
    from src.apps.core.events.bus import default_event_bus

    register_subscribers(default_event_bus)
    _register_model_signals()
    _configured = True


__all__ = [
    "McpEventType",
    "McpToolCallEvent",
    "publish_tool_call_event",
    "register",
    "register_subscribers",
]
