"""AuditPublisher — 注册式审计写入入口。"""
from __future__ import annotations

from datetime import datetime
from typing import TYPE_CHECKING
from uuid import uuid4

from django.db import transaction
from django.http import HttpRequest
from django.utils import timezone
from rest_framework.request import Request as DRFRequest

from src.apps.core.audit.snapshots import actor_snapshot as build_actor_snapshot
from src.apps.core.audit.snapshots import group_snapshot as build_group_snapshot
from src.apps.core.audit.snapshots import node_snapshot as build_node_snapshot
from src.apps.core.audit.snapshots import plugin_snapshot as build_plugin_snapshot
from src.apps.core.audit.plugin_action_ids import decode_plugin_audit_action_id
from src.apps.core.contracts.audit import AuditRecord
from src.apps.core.contracts.events import DomainEvent
from src.apps.core.events.bus import default_event_bus
from src.apps.core.modules.registry import default_module_registry
from src.util.Request import getClientIp
from src.util.api_i18n import DEFAULT_LOCALE
from src.util.api_i18n import normalize_request_id
from src.util.log_context import get_request_context
from src.util.logger import Log

if TYPE_CHECKING:
    from src.apps.user_manager.models import User


def _resolve_user(user: int | "User" | None) -> "User | None":
    """把操作者参数（用户 ID 或 User 实例）解析为 User 对象。

    Args:
        user: 用户 ID、User 实例或 None。

    Returns:
        解析后的 User；ID 不存在或传入 None 时返回 None。

    Raises:
        TypeError: 传入了不支持的操作者类型。
    """
    if user is None:
        return None
    from src.apps.user_manager.models import User
    from src.apps.user_manager.util.userUtils import get_user_by_id

    if isinstance(user, int):
        resolved = get_user_by_id(user)
        return resolved if isinstance(resolved, User) else None
    if isinstance(user, User):
        return user
    raise TypeError(f"不支持的审计操作者类型：{type(user)}")


def _optional_request_id(request) -> str:
    """读取中间件注入的 request_id；缺失时返回空串。

    ``request_id`` 由 ``RequestContextMiddleware`` 注入，纯 django ``HttpRequest``
    （管理命令、worker、内部任务、测试）没有该属性。审计是旁路，缺这个属性
    不能让它失败；用 try/except 而非 ``getattr``，与仓内其它属性兼容读取一致。
    """
    try:
        return str(request.request_id or "")
    except AttributeError:
        return ""


def _request_context(request: HttpRequest | DRFRequest | None = None) -> dict:
    """提取请求上下文（IP、User-Agent、request_id）；request 为 None 时回退到日志上下文。"""
    if request is None:
        context = get_request_context()
        request_id = "" if context.get("request_id") == "-" else context.get("request_id", "")
        return {"ip": "", "user_agent": "", "request_id": request_id}

    return {
        "ip": getClientIp(request),
        "user_agent": (request.META.get("HTTP_USER_AGENT") or "")[:512],
        "request_id": normalize_request_id(
            # request_id 由 RequestContextMiddleware 注入；纯 django HttpRequest
            # （管理命令、worker、内部任务、测试）没有该属性，直接访问会
            # AttributeError。与 auditTools 侧共用同一兜底实现。
            _optional_request_id(request)
            or request.META.get("HTTP_X_REQUEST_ID")
            or request.META.get("HTTP_X_CORRELATION_ID")
        ),
    }


def _snapshot(value, builder, explicit: dict | None = None) -> dict:
    """按优先级选择快照来源：显式字典 > 由 builder 从对象生成 > 空字典。"""
    if explicit is not None:
        return explicit
    if value is None:
        return {}
    return builder(value)


def _plugin_action_specs(action_id: str):
    """按编码后的插件 action_id 解析动态插件审计动作。"""
    decoded = decode_plugin_audit_action_id(action_id)
    if decoded is None:
        return None
    plugin_id, module, action = decoded
    from src.apps.plugin.core.definitions import is_registered_audit_action
    if not is_registered_audit_action(plugin_id, action, module):
        return None
    return {
        "category": "operation",
        "action_id": action_id,
        "module_id": f"plugin:{plugin_id}:{module}",
        "action": action,
        "module": module,
        "action_key": "",
        "module_key": "",
        "content_key": "",
        "severity": "info",
        "sensitive": False,
        "payload_schema_id": "",
        "payload_schema_version": 0,
    }


def _content_params_from_payload(param_names: tuple[str, ...], payload: dict | None, explicit: dict | None) -> dict:
    """从结构化 payload 派生审计文案参数。

    业务写入应把事实放到 payload；文案模板参数优先显式传入，未传时从 payload 中按
    AuditActionSpec.message_params_schema 提取，避免调用点重复拼接不可本地化 content。
    """
    if explicit is not None:
        return explicit
    source = payload or {}
    return {name: source[name] for name in param_names if name in source}


def _content_snapshot(content: str, content_key: str, params: dict) -> str:
    """生成旧字段兼容快照。

    content 不是新 UI 的事实来源；当调用方未传 content 时，仅保存默认语言渲染结果，
    方便旧导出和旧数据路径继续工作。
    """
    if content:
        return content
    if not content_key:
        return ""
    try:
        from src.apps.audit.i18n import AUDIT_I18N_CATALOG
        from src.util.api_i18n import translate_from_catalog
        return translate_from_catalog(AUDIT_I18N_CATALOG, content_key, DEFAULT_LOCALE, params, fallback="")
    except Exception:
        return ""


class AuditPublisher:
    """统一审计发布入口。"""

    @staticmethod
    def write(
        *,
        action_id: str,
        actor: int | "User" | None,
        content: str = "",
        request: HttpRequest | DRFRequest | None = None,
        payload: dict | None = None,
        actor_snapshot: dict | None = None,
        node=None,
        node_snapshot: dict | None = None,
        group=None,
        group_snapshot: dict | None = None,
        plugin=None,
        plugin_snapshot: dict | None = None,
        content_key: str = "",
        content_params: dict | None = None,
        occurred_at: datetime | None = None,
        idempotency_key: str = "",
        target_type: str = "",
        target_id: str = "",
        related_node_uuid: str = "",
        related_user_id: int | None = None,
        publish: bool = True,
    ) -> AuditRecord:
        """发布注册式审计事件。

        当前阶段只负责校验 action_id 并发布 DomainEvent；实际落库由后续
        apps/audit subscriber 接管。返回 AuditRecord 便于调用方测试和过渡。
        """
        plugin_spec = _plugin_action_specs(action_id)
        action_spec = default_module_registry.get_audit_action(action_id) if plugin_spec is None else None
        unregistered_action = action_spec is None and plugin_spec is None
        if unregistered_action:
            Log.warning(f"未注册的审计动作，按降级审计写入: {action_id}")

        module_spec = default_module_registry.get_audit_module(action_spec.audit_module_id) if action_spec else None
        if action_spec is not None and module_spec is None:
            raise ValueError(f"审计动作缺少模块声明：{action_id}")
        payload_schema = (
            default_module_registry.get_audit_payload_schema(action_spec.payload_schema_id)
            if action_spec is not None and action_spec.payload_schema_id
            else None
        )
        if action_spec is not None and action_spec.payload_schema_id and payload_schema is None:
            raise ValueError(f"审计动作缺少 payload schema：{action_id}")

        user = _resolve_user(actor)
        requires_actor = False if unregistered_action else (action_spec.requires_actor if action_spec is not None else True)
        if requires_actor and user is None:
            raise ValueError(f"审计动作需要操作者：{action_id}")

        request_context = _request_context(request)
        resolved_content_key = content_key or (
            plugin_spec["content_key"] if plugin_spec else ("" if unregistered_action else action_spec.message_key)
        )
        resolved_content_params = _content_params_from_payload(
            () if plugin_spec or unregistered_action else action_spec.message_params_schema,
            payload,
            content_params,
        )
        record = AuditRecord(
            category=plugin_spec["category"] if plugin_spec else ("operation" if unregistered_action else module_spec.category),
            action_id=plugin_spec["action_id"] if plugin_spec else (action_id if unregistered_action else action_spec.id),
            action=plugin_spec["action"] if plugin_spec else "",
            module_id=plugin_spec["module_id"] if plugin_spec else ("unregistered" if unregistered_action else module_spec.id),
            module=plugin_spec["module"] if plugin_spec else "",
            content=_content_snapshot(content, resolved_content_key, resolved_content_params),
            action_key=plugin_spec["action_key"] if plugin_spec else (
                "audit.action.unregistered" if unregistered_action else action_spec.label_key
            ),
            module_key=plugin_spec["module_key"] if plugin_spec else (
                "audit.module.unregistered" if unregistered_action else module_spec.label_key
            ),
            content_key=resolved_content_key,
            content_params=resolved_content_params,
            actor_id=user.id if user is not None else None,
            actor_snapshot=_snapshot(user, build_actor_snapshot, actor_snapshot),
            ip=request_context["ip"],
            user_agent=request_context["user_agent"],
            request_id=request_context["request_id"],
            node_snapshot=_snapshot(node, build_node_snapshot, node_snapshot),
            group_snapshot=_snapshot(group, build_group_snapshot, group_snapshot),
            plugin_snapshot=_snapshot(plugin, build_plugin_snapshot, plugin_snapshot),
            severity=plugin_spec["severity"] if plugin_spec else ("warn" if unregistered_action else action_spec.severity),
            sensitive=plugin_spec["sensitive"] if plugin_spec else (True if unregistered_action else action_spec.sensitive),
            payload=payload or {},
            payload_schema_id=plugin_spec["payload_schema_id"] if plugin_spec else (
                "" if unregistered_action else (action_spec.payload_schema_id or "")
            ),
            payload_schema_version=plugin_spec["payload_schema_version"] if plugin_spec else (payload_schema.version if payload_schema else 0),
            target_type=target_type,
            target_id=target_id,
            related_node_uuid=related_node_uuid,
            related_user_id=related_user_id,
        )
        event = DomainEvent(
            event_id=str(uuid4()),
            event_type="audit.write",
            occurred_at=occurred_at or timezone.now(),
            actor=None,
            payload=record,
            aggregate_type="audit",
            aggregate_id=action_id,
            idempotency_key=idempotency_key,
        )
        if publish:
            from src.apps.audit.services.delivery import deliver, enabled, operation_record

            if enabled() and operation_record(record):
                deliver(event)
            else:
                transaction.on_commit(lambda: default_event_bus.publish(event))
        return record

    @staticmethod
    def write_access_log(
        user: int | "User",
        ip: str | HttpRequest | DRFRequest,
        module: str | dict,
        content: str | dict = "",
        *,
        module_key: str = "",
        module_params: dict | None = None,
        content_key: str = "",
        content_params: dict | None = None,
        actor_snapshot: dict | None = None,
    ) -> None:
        """写一条访问审计（委托 auditTools 实现）。"""
        from src.apps.audit.util.auditTools import _impl_write_access_log as _impl
        _impl(
            user, ip, module, content,
            module_key=module_key, module_params=module_params,
            content_key=content_key, content_params=content_params,
            actor_snapshot=actor_snapshot,
        )

    @staticmethod
    def write_system_log(
        level: int,
        module: str | dict,
        content: str | dict,
        *,
        request: HttpRequest | DRFRequest | None = None,
        module_key: str = "",
        module_params: dict | None = None,
        content_key: str = "",
        content_params: dict | None = None,
    ) -> None:
        """写一条系统审计（委托 auditTools 实现）。"""
        from src.apps.audit.util.auditTools import _impl_write_system_log as _impl
        _impl(
            level, module, content,
            request=request,
            module_key=module_key, module_params=module_params,
            content_key=content_key, content_params=content_params,
        )

    @staticmethod
    def write_file_change_log(
        user: int | "User",
        action: str | dict,
        filepath: str,
        *,
        request: HttpRequest | DRFRequest | None = None,
        action_key: str = "",
        action_params: dict | None = None,
        actor_snapshot: dict | None = None,
    ) -> None:
        """写一条文件变更审计（委托 auditTools 实现）。"""
        from src.apps.audit.util.auditTools import _impl_write_file_change_log as _impl
        _impl(
            user, action, filepath,
            request=request,
            action_key=action_key, action_params=action_params,
            actor_snapshot=actor_snapshot,
        )

    @staticmethod
    def write_audit(
        user: int | "User",
        action: str | dict,
        module: str | dict,
        content: str | dict,
        *,
        request: HttpRequest | DRFRequest | None = None,
        action_key: str = "",
        action_params: dict | None = None,
        module_key: str = "",
        module_params: dict | None = None,
        content_key: str = "",
        content_params: dict | None = None,
        actor_snapshot: dict | None = None,
        node=None,
        node_snapshot: dict | None = None,
        group=None,
        group_snapshot: dict | None = None,
        plugin=None,
        plugin_snapshot: dict | None = None,
    ) -> None:
        """写一条操作审计（非注册式旧契约的等价入口）。"""
        from src.apps.audit.util.auditTools import _impl_write_audit as _impl
        _impl(
            user, action, module, content,
            request=request,
            action_key=action_key, action_params=action_params,
            module_key=module_key, module_params=module_params,
            content_key=content_key, content_params=content_params,
            actor_snapshot=actor_snapshot,
            node=node, node_snapshot=node_snapshot,
            group=group, group_snapshot=group_snapshot,
            plugin=plugin, plugin_snapshot=plugin_snapshot,
        )

    @staticmethod
    def write_user_session_log(
        user_id: int,
        action: int,
        ip: str | HttpRequest | DRFRequest,
    ) -> None:
        """写一条用户会话审计（委托 auditTools 实现）。"""
        from src.apps.audit.util.auditTools import _impl_write_user_session_log as _impl
        _impl(user_id, action, ip)

    @staticmethod
    def write_node_session_log(
        node_uuid,
        action: int,
        ip: str | HttpRequest | DRFRequest,
    ) -> None:
        """写一条节点会话审计（委托 auditTools 实现）。"""
        from src.apps.audit.util.auditTools import _impl_write_node_session_log as _impl
        _impl(node_uuid, action, ip)


default_audit_publisher = AuditPublisher()
