"""消息中心事件订阅，监听核心域事件并按集群权限边界通过模板契约派发通知。"""
from __future__ import annotations

import asyncio
import concurrent.futures
import functools
import re
from collections.abc import Callable
from typing import Any

from django.core.cache import cache

from src.apps.core.contracts.events import DomainEvent
from src.apps.core.contracts.notifications import NotificationRequest
from src.apps.core.events.bus import default_event_bus
from src.apps.group.events import ClusterEventTypes
from src.apps.message.services.notification_service import NotificationService
from src.util.cache_keys import (
    CACHE_PREFIX_NOTIFICATION_RATE_LIMIT,
    CACHE_TTL_NOTIFICATION_RATE_LIMIT,
)
from src.util.logger import Log

# 事件循环内切换同步 ORM 执行的工作线程池（有界，进程级复用）。
_DB_WORKER_POOL: concurrent.futures.ThreadPoolExecutor | None = None
_DB_WORKER_POOL_MAX_WAIT_SECONDS = 15


def _db_worker_pool() -> concurrent.futures.ThreadPoolExecutor:
    """惰性创建有界数据库工作线程池。

    Returns:
        进程级复用的 ``ThreadPoolExecutor`` 实例。
    """
    global _DB_WORKER_POOL
    if _DB_WORKER_POOL is None:
        _DB_WORKER_POOL = concurrent.futures.ThreadPoolExecutor(
            max_workers=4, thread_name_prefix="message-subscriber-db",
        )
    return _DB_WORKER_POOL


def _async_db_safe(fn: Callable[[DomainEvent], None]) -> Callable[[DomainEvent], None]:
    """订阅者入口包装：发布方处于运行中事件循环时，整体切到工作线程执行。

    订阅者注册为同步回调，但发布方可能在异步上下文中（调度器恢复任务的事件循环、
    WS 消费者）。Django 禁止在带异步标记的线程执行同步 ORM（``SynchronousOnlyOperation``），
    该异常会被发布方的 try/except 吞掉并导致通知静默丢失。切换到工作线程可清除异步
    上下文并安全执行同步 ORM。

    Args:
        fn: 同步域事件处理器。

    Returns:
        可在同步与异步线程中安全调用的包装回调函数。
    """
    @functools.wraps(fn)
    def _wrapper(event: DomainEvent) -> None:
        """在存在运行中事件循环时提交至工作线程池执行 ``fn``，否则直接调用。

        Args:
            event: 传递给订阅者的域事件对象。
        """
        try:
            asyncio.get_running_loop()
        except RuntimeError:
            return fn(event)
        future = _db_worker_pool().submit(fn, event)
        return future.result(timeout=_DB_WORKER_POOL_MAX_WAIT_SECONDS)

    return _wrapper


def _rate_limit_acquire(event_type: str, entity_id: str) -> bool:
    """为指定事件类型与实体获取缓存通知限流令牌。

    Args:
        event_type: 事件类型标识。
        entity_id: 用于去重限流的目标实体标识。

    Returns:
        允许派发通知时返回 ``True``，被限流时返回 ``False``。
    """
    if not entity_id:
        return True
    key = f"{CACHE_PREFIX_NOTIFICATION_RATE_LIMIT}{event_type}:{entity_id}"
    try:
        return bool(cache.add(key, "1", timeout=CACHE_TTL_NOTIFICATION_RATE_LIMIT))
    except Exception as exc:
        Log.warning(f"通知限流缓存写入失败，按允许通知处理: {exc}")
        return True


def _operator_user_ids_for_group(group) -> set[int]:
    """收集节点组的负责人及持有有效访问策略的操作员用户 ID。

    Args:
        group: ``Node_Group`` 实例或 ``None``。

    Returns:
        对 ``group`` 具备操作权限的用户 ID 集合。
    """
    from src.apps.group.manager.repositories.group_access_repository import (
        GroupAccessRepository,
    )
    from src.apps.group.manager.models import GroupAccessPolicy

    user_ids: set[int] = set()
    if group is None:
        return user_ids
    if group.leader_id:
        user_ids.add(int(group.leader_id))
    active_q = GroupAccessRepository._active_policy_q()
    policy_user_ids = (
        GroupAccessPolicy.objects.filter(group=group)
        .filter(active_q)
        .values_list("user_id", flat=True)
    )
    user_ids.update(int(uid) for uid in policy_user_ids if uid)
    return user_ids


def _send_to_users(
    *,
    title: str,
    content: str,
    user_ids: set[int],
    link_url: str = "",
    link_label: str = "",
    category: str = "system",
    level: str = "info",
    source: str = "",
    template_key: str = "",
    variables: dict | None = None,
) -> int:
    """通过 ``NotificationService`` 向指定用户集合派发通知。

    Args:
        title: 通知标题。
        content: 通知正文。
        user_ids: 目标收件人用户 ID 集合。
        link_url: 可选站内相对跳转地址。
        link_label: 可选跳转按钮文案。
        category: 消息分类标识。
        level: 消息级别。
        source: 来源模块标识。
        template_key: 可选模板标识。
        variables: 可选模板渲染变量字典。

    Returns:
        实际投递的用户数；无收件人或失败时返回 ``0``。
    """
    if not user_ids:
        return 0
    try:
        # 兼容现有测试 mock `NotificationService.send_messages_bulk` 的路径：
        # 带模板标识时走 `send_notification_request`，其余情况直接调用 `send_messages_bulk`。
        if template_key:
            result = NotificationService.send_notification_request(
                NotificationRequest(
                    recipient_user_ids=tuple(sorted(user_ids)),
                    title=title,
                    content=content,
                    category=category,
                    level=level,
                    source=source,
                    link_url=link_url,
                    link_label=link_label,
                    template_key=template_key,
                    variables=variables or {},
                    dispatch_external_channels=True,
                )
            )
            return result.delivered_count
        return NotificationService.send_messages_bulk(
            title=title,
            content=content,
            recipient_ids=user_ids,
            category=category,
            level=level,
            source=source,
            link_url=link_url,
            link_label=link_label,
            dispatch_external_channels=True,
        )
    except Exception as exc:
        Log.error(f"批量通知发送失败 user_ids={sorted(user_ids)}: {exc}")
        return 0


@_async_db_safe
def _on_node_offline(event: DomainEvent) -> None:
    """节点离线时通知所属集群的操作员。

    Args:
        event: 携带节点 ``uuid`` 与可选 ``name`` 的域事件。
    """
    payload = event.payload if isinstance(event.payload, dict) else {}
    node_uuid = payload.get("uuid")
    node_name = payload.get("name") or node_uuid or ""
    if not node_uuid:
        return
    if not _rate_limit_acquire("node.offline", str(node_uuid)):
        Log.debug(f"节点离线通知已限流: {node_uuid}")
        return

    from src.apps.group.manager.repositories.group_access_repository import (
        GroupAccessRepository,
    )

    groups = GroupAccessRepository.get_node_groups(node_uuid)
    user_ids: set[int] = set()
    for group in groups:
        user_ids.update(_operator_user_ids_for_group(group))
    if not user_ids:
        return

    title = f"节点离线告警: {node_name}"
    content = f"节点 {node_name} (UUID: {node_uuid}) 已离线，请及时检查。"
    _send_to_users(
        title=title,
        content=content,
        user_ids=user_ids,
        link_url="/node_manager/cluster/workspace",
        link_label="前往集群工作区",
        category="node.alert",
        level="error",
        source="node_manager",
        template_key="node.offline",
        variables={"node_name": str(node_name), "node_uuid": str(node_uuid)},
    )


@_async_db_safe
def _on_cluster_task_run_finished(event: DomainEvent) -> None:
    """集群任务存在失败节点时通知所属集群操作员。

    Args:
        event: 携带任务运行结果元数据的域事件。
    """
    payload = event.payload if isinstance(event.payload, dict) else {}
    task_uuid = payload.get("task_uuid")
    if not task_uuid:
        return
    success = bool(payload.get("success", False))
    failed = int(payload.get("failed") or 0)
    if success and failed <= 0:
        return

    from src.apps.group.group_task.models import GroupTask

    task = (
        GroupTask.objects.select_related("node_group", "node_group__leader")
        .filter(uuid=task_uuid)
        .first()
    )
    if task is None or task.node_group is None:
        return

    rate_key = f"{task_uuid}:{payload.get('batch_uuid', '')}"
    if not _rate_limit_acquire("cluster.task.run_finished", rate_key):
        Log.debug(f"任务失败通知已限流: {rate_key}")
        return

    user_ids = _operator_user_ids_for_group(task.node_group)
    if not user_ids:
        return

    title = f"集群任务执行失败: {task.name}"
    content = (
        f"集群任务 {task.name} 在集群 {task.node_group.name} 上执行存在失败"
        f"（失败节点数: {failed}）。请前往任务列表查看。"
    )
    _send_to_users(
        title=title,
        content=content,
        user_ids=user_ids,
        link_url=f"/node_manager/cluster/workspace/tasks?group_id={task.node_group_id}",
        link_label="查看任务列表",
        category="cluster.task",
        level="warning",
        source="group_task",
        template_key="cluster.task.failed",
        variables={
            "task_name": str(task.name),
            "group_name": str(task.node_group.name),
            "failed_count": failed,
        },
    )


@_async_db_safe
def _on_node_tags_changed(event: DomainEvent) -> None:
    """节点标签变更时通知包含动态规则的集群操作员。

    Args:
        event: 携带节点 ``uuid`` 与可选 ``name`` 的域事件。
    """
    payload = event.payload if isinstance(event.payload, dict) else {}
    node_uuid = payload.get("uuid")
    node_name = payload.get("name") or payload.get("node_name") or node_uuid or ""
    if not node_uuid:
        return
    if not _rate_limit_acquire("cluster.node.tags_changed", str(node_uuid)):
        Log.debug(f"节点标签变更通知已限流: {node_uuid}")
        return

    from src.apps.group.manager.models import Node_Group

    affected_groups = list(
        Node_Group.objects.filter(
            dynamic_rule__isnull=False,
            dynamic_rule__kind="dynamic",
        ).distinct()
    )
    if not affected_groups:
        return

    user_ids: set[int] = set()
    for group in affected_groups:
        user_ids.update(_operator_user_ids_for_group(group))
    if not user_ids:
        return

    groups_text = "、".join(g.name for g in affected_groups)
    title = f"节点标签变更: {node_name}"
    content = (
        f"节点 {node_name} (UUID: {node_uuid}) 的标签已更新，"
        f"以下含动态规则的集群可能受影响：{groups_text}"
    )
    _send_to_users(
        title=title,
        content=content,
        user_ids=user_ids,
        category="node.alert",
        level="info",
        source="node_manager",
        template_key="node.tags_changed",
        variables={
            "node_name": str(node_name),
            "node_uuid": str(node_uuid),
            "affected_groups": groups_text,
        },
    )


_SUBSCRIBER_OWNER = "system"


def _plugin_bus_node_offline(event) -> None:
    """将插件事件总线的 ``node.offline`` 事件适配转发给域事件处理器。

    Args:
        event: 携带 ``data`` 映射的插件事件对象。
    """
    payload = getattr(event, "data", None)
    if not isinstance(payload, dict):
        return
    _on_node_offline(_make_domain_event("node.offline", payload))


def _make_domain_event(event_type: str, payload: dict) -> DomainEvent:
    """根据事件类型与载荷字典构造合成 ``DomainEvent`` 对象。

    Args:
        event_type: 事件类型字符串。
        payload: 事件载荷字典。

    Returns:
        构造出的 ``DomainEvent`` 实例。
    """
    from datetime import datetime
    import uuid as _uuid

    return DomainEvent(
        event_id=str(_uuid.uuid4()),
        event_type=event_type,
        occurred_at=datetime.now(),
        actor=None,
        payload=payload,
    )


def _subscribe_domain_once(bus, event_name: str, handler) -> None:
    """避免重复注册，向域事件总线订阅处理器。

    Args:
        bus: 域事件总线实例。
        event_name: 待订阅的事件名称。
        handler: 订阅回调函数。
    """
    existing = bus._subscribers.get(event_name, ())
    if any(item is handler for item in existing):
        return
    bus.subscribe(event_name, handler)


def _subscribe_plugin_once(bus, event_name: str, handler) -> None:
    """避免重复注册，向插件事件总线订阅处理器。

    Args:
        bus: 插件事件总线实例。
        event_name: 待订阅的事件名称。
        handler: 订阅回调函数。
    """
    for subscriber in bus.get_subscribers(event_name):
        if subscriber["handler"] is handler:
            return
    bus.subscribe(event_name, _SUBSCRIBER_OWNER, handler)


@_async_db_safe
def _on_tdengine_state_changed(event: DomainEvent) -> None:
    """TDengine 降级或恢复时通知超级管理员。

    Args:
        event: TDengine 状态切换域事件。
    """
    from src.apps.permission_manager.models import UserGroupMembership

    event_type = event.event_type
    payload = event.payload if isinstance(event.payload, dict) else {}
    entity_id = "tdengine"
    if not _rate_limit_acquire(event_type, entity_id):
        return
    user_ids: set[int] = {
        int(uid)
        for uid in UserGroupMembership.objects.filter(
            group__key="super_admin",
            group__disable=False,
        ).values_list("user_id", flat=True)
        if uid
    }
    if not user_ids:
        return
    if event_type.endswith("recovered"):
        _send_to_users(
            title="TDengine 已恢复",
            content="时序数据库已恢复，遥测恢复写入 TDengine，降级期数据正在回迁。",
            user_ids=user_ids,
            category="system",
            level="success",
            source="tdengine",
            template_key="system.tdengine_recovered",
        )
    else:
        reason = str(payload.get("reason") or "未知原因")
        _send_to_users(
            title="TDengine 降级告警",
            content=f"时序数据库不可用（{reason}），监控图表历史区间可能空档，恢复后将自动回迁。",
            user_ids=user_ids,
            category="system",
            level="warning",
            source="tdengine",
            template_key="system.tdengine_degraded",
            variables={"reason": reason},
        )


@_async_db_safe
def _on_s3_state_changed(event: DomainEvent) -> None:
    """S3 对象存储降级或恢复时通知超级管理员。

    Args:
        event: S3 存储状态切换域事件。
    """
    from src.apps.permission_manager.models import UserGroupMembership

    event_type = event.event_type
    payload = event.payload if isinstance(event.payload, dict) else {}
    if not _rate_limit_acquire(event_type, "s3"):
        return
    user_ids: set[int] = {
        int(uid)
        for uid in UserGroupMembership.objects.filter(
            group__key="super_admin",
            group__disable=False,
        ).values_list("user_id", flat=True)
        if uid
    }
    if not user_ids:
        return
    if event_type.endswith("recovered"):
        _send_to_users(
            title="S3存储 已恢复",
            content="对象存储已恢复，文件读写恢复 S3，本地暂存对象正在回迁。",
            user_ids=user_ids,
            category="system",
            level="success",
            source="s3_storage",
            template_key="system.s3_recovered",
        )
    else:
        reason = str(payload.get("reason") or "未知原因")
        _send_to_users(
            title="S3存储 降级告警",
            content=f"对象存储不可用（{reason}），文件读写暂存本地文件系统，恢复后将自动回迁。",
            user_ids=user_ids,
            category="system",
            level="warning",
            source="s3_storage",
            template_key="system.s3_degraded",
            variables={"reason": reason},
        )


@_async_db_safe
def _on_plugin_load_failed(event: DomainEvent) -> None:
    """已启用插件加载失败时通知有效的超级管理员。

    Args:
        event: 插件加载失败域事件。
    """
    from django.db.models import Q
    from django.utils import timezone
    from src.apps.permission_manager.models import UserGroupMembership

    payload = event.payload if isinstance(event.payload, dict) else {}
    plugin_id = str(payload.get("plugin_id") or "unknown")
    if not re.fullmatch(r"[a-zA-Z0-9][a-zA-Z0-9_-]{0,99}", plugin_id):
        plugin_id = "unknown"
    process_role = str(payload.get("process") or "panel")
    if process_role not in {"panel", "run_worker", "run_scheduler", "runserver"}:
        process_role = "panel"
    reason = {
        "permission_not_approved": "必要权限未审批",
        "agreement_required": "必要协议未确认",
        "dependency_unavailable": "依赖插件不可用",
        "load_error": "加载时发生错误",
    }.get(str(payload.get("reason") or ""), "加载时发生错误")
    if not _rate_limit_acquire(event.event_type, f"{process_role}:{plugin_id}"):
        return
    user_ids: set[int] = {
        int(uid)
        for uid in UserGroupMembership.objects.filter(
            Q(expires_at__isnull=True) | Q(expires_at__gt=timezone.now()),
            group__key="super_admin",
            group__disable=False,
            context_hash="global",
            user__disable=False,
        ).values_list("user_id", flat=True)
        if uid
    }
    if not user_ids:
        return
    _send_to_users(
        title=f"插件加载失败：{plugin_id}",
        content=f"进程 {process_role} 加载已启用插件 {plugin_id} 失败：{reason}。请前往插件管理查看详情。",
        user_ids=user_ids,
        category="system",
        level="error",
        source="plugin_runtime",
        link_url="/plugins",
        link_label="查看插件管理",
    )


def register_notification_subscribers() -> None:
    """幂等地在插件总线与域事件总线上注册全部通知订阅者。"""
    from src.apps.plugin.core.event_bus import EventBus
    from src.apps.s3_storage.state import S3_EVENT_DEGRADED, S3_EVENT_RECOVERED
    from src.apps.tdengine.degradation import (
        TDENGINE_EVENT_DEGRADED,
        TDENGINE_EVENT_RECOVERED,
    )

    _subscribe_plugin_once(EventBus(), "node.offline", _plugin_bus_node_offline)
    _subscribe_domain_once(
        default_event_bus,
        ClusterEventTypes.CLUSTER_TASK_RUN_FINISHED,
        _on_cluster_task_run_finished,
    )
    _subscribe_domain_once(
        default_event_bus,
        ClusterEventTypes.NODE_TAGS_CHANGED,
        _on_node_tags_changed,
    )
    _subscribe_domain_once(
        default_event_bus,
        TDENGINE_EVENT_DEGRADED,
        _on_tdengine_state_changed,
    )
    _subscribe_domain_once(
        default_event_bus,
        TDENGINE_EVENT_RECOVERED,
        _on_tdengine_state_changed,
    )
    _subscribe_domain_once(
        default_event_bus,
        S3_EVENT_DEGRADED,
        _on_s3_state_changed,
    )
    _subscribe_domain_once(
        default_event_bus,
        S3_EVENT_RECOVERED,
        _on_s3_state_changed,
    )
    _subscribe_domain_once(
        default_event_bus,
        "plugin.load_failed",
        _on_plugin_load_failed,
    )
    Log.info("消息中心事件订阅已注册")
