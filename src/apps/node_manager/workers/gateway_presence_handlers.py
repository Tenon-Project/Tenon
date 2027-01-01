"""节点在线/离线、资产上报、边沿告警与终端审计事件持久化处理器。"""
from __future__ import annotations

import time
from collections.abc import Mapping
from datetime import datetime
from typing import Any

from django.core.cache import cache
from django.db import transaction
from django.utils import timezone

from src.apps.node_manager.workers.gateway_terminal_handlers import (
    _extract_ip,
    _publish_plugin_event,
    _safe_int,
    handle_terminal_command_blocked,
    handle_terminal_session_closed,
    handle_terminal_session_created,
)
from src.util.cache_keys import (
    CACHE_PREFIX_NODE_CAPABILITIES,
    CACHE_PREFIX_NODE_SAFE_FLAGS,
    CACHE_PREFIX_NODE_SERVICE_ENDPOINT,
    CACHE_TTL_NODE_HANDSHAKE_METADATA,
)
from src.util.datetime_utils import parse_datetime_as_aware
from src.util.logger import Log


def handle_node_online(node_uuid: str, payload: dict[str, Any]) -> None:
    """处理节点上线事件：更新节点协议版本、能力与安全开关，落在线事件并在提交后联动缓存与通知。

    Args:
        node_uuid: 节点 UUID，为空时从 payload 的 node_uuid 字段解析。
        payload: 网关上报的上线载荷（remote_addr、protocol_version、capabilities、safe_flags 等）。
    """
    from src.apps.core.audit.publisher import default_audit_publisher
    from src.apps.node_manager.models import Node, Node_BaseInfo, Node_Event
    from src.apps.node_manager.services.system_operations import NodeSystemOperationService
    from src.apps.node_manager.utils.node_cache import (
        sync_node_alarm_rule_cache,
        sync_node_init_config_cache,
    )
    from src.apps.screen.utils import screenUtil

    resolved_uuid = str(node_uuid or payload.get("node_uuid") or "").strip()
    if not resolved_uuid:
        return
    remote_ip = _extract_ip(str(payload.get("remote_addr") or payload.get("client_ip") or ""))
    proto_ver = _safe_int(payload.get("protocol_version"), default=0)
    node_name = str(payload.get("node_name") or "")
    agent_version = str(payload.get("agent_version") or "").strip()[:256]
    capabilities = payload.get("capabilities")
    safe_flags = payload.get("safe_flags")

    with transaction.atomic():
        node = Node.objects.select_for_update().filter(uuid=resolved_uuid).first()
        if node is None:
            return
        node_name = node_name or node.name
        node_updates: list[str] = []
        if proto_ver > 0 and node.protocol_version != proto_ver:
            node.protocol_version = proto_ver
            node_updates.append("protocol_version")
        if isinstance(capabilities, list) and node.capabilities != list(capabilities):
            node.capabilities = list(capabilities)
            node_updates.append("capabilities")
        if isinstance(safe_flags, Mapping) and node.safe_flags != dict(safe_flags):
            node.safe_flags = dict(safe_flags)
            node_updates.append("safe_flags")
        if node_updates:
            node.save(update_fields=node_updates)

        base_info = Node_BaseInfo.objects.select_for_update().filter(node=node).first()
        if base_info is None:
            base_info = Node_BaseInfo.objects.create(
                node=node,
                online=True,
                node_version=agent_version or None,
            )
        else:
            base_updates: list[str] = []
            if not base_info.online:
                base_info.online = True
                base_updates.append("online")
            if agent_version and base_info.node_version != agent_version:
                base_info.node_version = agent_version
                base_updates.append("node_version")
            if base_updates:
                base_info.save(update_fields=base_updates)

        Node_Event.objects.create(node=node, type="节点已连接", level="Info", description="", end_time=timezone.now())

        def _after_commit() -> None:
            """事务提交后的副作用：写缓存、审计日志、标记在线并通知大屏与插件。"""
            if isinstance(safe_flags, Mapping):
                cache.set(
                    f"{CACHE_PREFIX_NODE_SAFE_FLAGS}{resolved_uuid}",
                    dict(safe_flags),
                    timeout=CACHE_TTL_NODE_HANDSHAKE_METADATA,
                )
            if isinstance(capabilities, list):
                cache.set(
                    f"{CACHE_PREFIX_NODE_CAPABILITIES}{resolved_uuid}",
                    list(capabilities),
                    timeout=CACHE_TTL_NODE_HANDSHAKE_METADATA,
                )
            if remote_ip:
                cache.set(
                    f"{CACHE_PREFIX_NODE_SERVICE_ENDPOINT}{resolved_uuid}",
                    {"host": remote_ip, "gateway_id": str(payload.get("gateway_id") or "")},
                    timeout=3600,
                )
            default_audit_publisher.write_node_session_log(resolved_uuid, 0, remote_ip or "0.0.0.0")
            NodeSystemOperationService.mark_node_online(resolved_uuid)
            sync_node_alarm_rule_cache(resolved_uuid)
            sync_node_init_config_cache(resolved_uuid)
            try:
                screenUtil.node_go_online({
                    "uuid": resolved_uuid,
                    "ip": remote_ip or "0.0.0.0",
                    "name": node_name,
                    "baseInfo": base_info,
                })
            except Exception as exc:
                Log.warning(f"[GatewayEvents] screenUtil.node_go_online 异常: {exc}")
            _publish_plugin_event("node.online", {"uuid": resolved_uuid, "name": node_name})
            try:
                from src.apps.plugin.core.manager import plugin_manager
                if node.capabilities != ["grpc_reverse_tunnel"] or node.safe_flags.get("load_plugins") is True:
                    plugin_manager.sync_enabled_node_plugins_for_node(resolved_uuid)
                plugin_manager.sync_disabled_plugins_for_node(resolved_uuid)
            except Exception as exc:
                Log.warning(f"[GatewayEvents] 同步节点插件状态失败 node={resolved_uuid}: {exc}")

        transaction.on_commit(_after_commit)


def handle_node_offline(node_uuid: str, payload: dict[str, Any]) -> None:
    """处理节点离线事件：比对路由 epoch 防止旧事件覆盖新连接，置离线并在提交后清理联动状态。

    Args:
        node_uuid: 节点 UUID，为空时从 payload 的 node_uuid 字段解析。
        payload: 网关上报的离线载荷（conn_epoch、reason、remote_addr 等）。
    """
    from src.apps.core.audit.publisher import default_audit_publisher
    from src.apps.group.file_send.services.file_send_service_v2 import FileSendServiceV2
    from src.apps.node_manager.models import Node, Node_BaseInfo, Node_Event
    from src.apps.node_manager.services.system_operations import NodeSystemOperationService
    from src.apps.node_manager.utils.node_cache import delete_node_usage, get_node_gateway_route
    from src.apps.screen.utils import screenUtil

    resolved_uuid = str(node_uuid or payload.get("node_uuid") or "").strip()
    if not resolved_uuid:
        return

    event_epoch = str(payload.get("conn_epoch") or "").strip()
    route = get_node_gateway_route(resolved_uuid)
    if isinstance(route, dict) and route.get("internal_grpc_addr"):
        current_epoch = str(route.get("conn_epoch") or "").strip()
        if not event_epoch or (current_epoch and current_epoch != event_epoch):
            Log.info(f"[GatewayEvents] 节点 {resolved_uuid} 存在更新路由 (epoch={current_epoch}), 跳过离线事件 {event_epoch}")
            return

    reason = str(payload.get("reason") or "gateway_disconnect")
    remote_ip = _extract_ip(str(payload.get("remote_addr") or ""))

    with transaction.atomic():
        node = Node.objects.select_for_update().filter(uuid=resolved_uuid).first()
        if node is None:
            return
        base_info = Node_BaseInfo.objects.select_for_update().filter(node=node).first()
        if base_info is not None and base_info.online:
            base_info.online = False
            base_info.save(update_fields=["online"])

        now = timezone.now()
        Node_Event.objects.filter(node=node, end_time=None).update(end_time=now)
        Node_Event.objects.create(node=node, type="节点已断开", level="Warning", description=reason[:512], end_time=now)
        node_name = node.name

        def _after_commit() -> None:
            """事务提交后的清理：删用量缓存、写离线审计、补偿文件分发并通知大屏与插件。"""
            delete_node_usage(resolved_uuid)
            cache.delete(f"{CACHE_PREFIX_NODE_SERVICE_ENDPOINT}{resolved_uuid}")
            try:
                default_audit_publisher.write_node_session_log(resolved_uuid, 1, remote_ip or "0.0.0.0")
            except Exception as exc:
                Log.warning(f"[GatewayEvents] 写入节点离线审计日志失败: {exc}")
            try:
                NodeSystemOperationService.mark_node_offline(resolved_uuid)
            except Exception as exc:
                Log.warning(f"[GatewayEvents] 标记系统维护操作离线失败: {exc}")
            try:
                FileSendServiceV2.mark_node_offline(node_uuid=resolved_uuid, reason=reason)
            except Exception as exc:
                Log.warning(f"[GatewayEvents] 补偿文件分发进度失败: {exc}")
            try:
                from src.apps.plugin.core.manager import plugin_manager
                plugin_manager.mark_uninstall_node_offline(resolved_uuid)
            except Exception as exc:
                Log.warning(f"[GatewayEvents] 标记节点插件卸载离线状态失败: {exc}")
            try:
                screenUtil.task_stop(resolved_uuid)
                screenUtil.node_go_offline(resolved_uuid)
                screenUtil.remove_alarming(resolved_uuid)
            except Exception as exc:
                Log.warning(f"[GatewayEvents] screenUtil 离线清理异常: {exc}")
            _publish_plugin_event("node.offline", {"uuid": resolved_uuid, "name": node_name})

        transaction.on_commit(_after_commit)


def handle_node_inventory_reported(node_uuid: str, payload: dict[str, Any]) -> None:
    """处理资产上报事件：持久化 refresh_info 基础信息、磁盘分区与系统档案，并入队 MIG 加速器清单任务。

    Args:
        node_uuid: 节点 UUID，为空时从 payload 的 node_uuid 字段解析。
        payload: 资产上报载荷（refresh_info、mig_inventory）。
    """
    from src.apps.node_manager.models import Node, Node_BaseInfo, Node_DiskPartition, NodeSystemProfile
    from src.apps.node_manager.services.mig_inventory import (
        ACCELERATOR_INVENTORY_TASK_TYPE,
        normalize_mig_inventory,
    )
    from src.apps.node_manager.utils.nodeUtil import dedupe_disk_partitions, parse_non_negative_uint64, update_hardware
    from src.apps.workers.task_queue import TaskQueue

    resolved_uuid = str(node_uuid or payload.get("node_uuid") or "").strip()
    if not resolved_uuid:
        return
    refresh_info = payload.get("refresh_info")
    mig_inventory = payload.get("mig_inventory")

    if isinstance(refresh_info, Mapping):
        cpu_info = refresh_info.get("cpu") if isinstance(refresh_info.get("cpu"), Mapping) else {}
        boot_time = parse_datetime_as_aware(refresh_info.get("boot_time"))
        with transaction.atomic():
            node = Node.objects.select_for_update().filter(uuid=resolved_uuid).first()
            if node is None:
                return
            base_info, _ = Node_BaseInfo.objects.select_for_update().get_or_create(node=node)
            base_info.system = str(refresh_info.get("system") or base_info.system or "")[:100]
            base_info.system_release = str(refresh_info.get("system_release") or base_info.system_release or "")[:100]
            base_info.system_build_version = str(refresh_info.get("system_build_version") or base_info.system_build_version or "")[:255]
            base_info.hostname = str(refresh_info.get("hostname") or base_info.hostname or "")[:255]
            if boot_time is not None:
                base_info.boot_time = boot_time
            base_info.architecture = str(cpu_info.get("architecture") or base_info.architecture or "")[:50]
            base_info.core_count = _safe_int(cpu_info.get("core"), base_info.core_count or 0)
            base_info.processor_count = _safe_int(cpu_info.get("processor"), base_info.processor_count or 0)
            base_info.memory_total = _safe_int(refresh_info.get("memory_total"), base_info.memory_total or 0)

            raw_disks = refresh_info.get("disks")
            update_hardware(base_info, cpu_info.get("model"), refresh_info.get("storage_total_bytes"),
                            refresh_info.get("storage_free_bytes"), raw_disks if isinstance(raw_disks, list) else [])
            if isinstance(raw_disks, list):
                disks = dedupe_disk_partitions(raw_disks)
                devices = [d["device"] for d in disks]
                existing = {d.device: d for d in Node_DiskPartition.objects.select_for_update().filter(node=node)}
                Node_DiskPartition.objects.filter(node=node).exclude(device__in=devices).delete()
                persisted = []
                for item in disks:
                    disk = existing.get(item["device"]) or Node_DiskPartition(node=node, device=item["device"])
                    disk.mount_point = item["mount_point"]
                    disk.fs_type = item["fs_type"]
                    disk.total = parse_non_negative_uint64(item.get("total"))
                    disk.used = parse_non_negative_uint64(item.get("used", 0), disk.total)
                    disk.save()
                    persisted.append(disk)
                base_info.disk_list.set(persisted)

            base_info.save()
            profile = refresh_info.get("system_profile")
            if isinstance(profile, Mapping):
                def profile_text(key: str) -> str:
                    """按模型字段最大长度裁剪并清洗系统档案文本字段。"""
                    limit = NodeSystemProfile._meta.get_field(key).max_length
                    return str(profile.get(key) or "").replace("\x00", "")[:limit]

                NodeSystemProfile.objects.update_or_create(
                    node=node,
                    defaults={
                        "os_family": profile_text("os_family"),
                        "product_name": profile_text("product_name"),
                        "version": profile_text("version"),
                        "build_version": profile_text("build_version"),
                        "architecture": profile_text("architecture"),
                        "system_role": profile_text("system_role"),
                        "linux_id": profile_text("linux_id"),
                        "openwrt_target":profile_text("openwrt_target")[:96],"openwrt_arch":profile_text("openwrt_arch")[:48],"kernel_vermagic":profile_text("kernel_vermagic")[:128],
                        "id_like": list(profile.get("id_like") or []),
                        "version_id": profile_text("version_id"),
                        "version_codename": profile_text("version_codename"),
                        "pretty_name": profile_text("pretty_name"),
                        "init_system": profile_text("init_system"),
                        "package_manager": profile_text("package_manager"),
                        "execution_identity": profile_text("execution_identity"),
                        "elevated": bool(profile.get("elevated", False)),
                        "supports_sudo": bool(profile.get("supports_sudo", False)),
                        "capabilities": list(profile.get("capabilities") or []),
                        "support_state": profile_text("support_state") or "unrecognized",
                        "reboot_required": bool(profile.get("reboot_required", False)),
                        "windows_update_api_supported": bool(profile.get("windows_update_api_supported", False)),
                        "windows_update_service_state": profile_text("windows_update_service_state"),
                        "windows_update_policy_state": profile_text("windows_update_policy_state"),
                        "windows_update_wsus_managed": bool(profile.get("windows_update_wsus_managed", False)),
                    },
                )
            hostname_val = base_info.hostname
            transaction.on_commit(
                lambda: _publish_plugin_event("node.info_updated", {"node_uuid": resolved_uuid, "hostname": hostname_val})
            )

    if isinstance(mig_inventory, Mapping) and isinstance(mig_inventory.get("gpus"), list):
        try:
            accelerators = normalize_mig_inventory(mig_inventory.get("gpus"))
            from src.apps.node_manager.services.accelerator_static_order import static_task_payload
            inventory_payload, idempotency_key = static_task_payload(resolved_uuid, accelerators, payload)
            TaskQueue.enqueue(
                queue="default",
                task_type=ACCELERATOR_INVENTORY_TASK_TYPE,
                payload=inventory_payload,
                idempotency_key=idempotency_key,
            )
        except (ValueError, TypeError) as exc:
            Log.warning(f"[GatewayEvents] 处理 MIG 加速器清单失败 node={resolved_uuid}: {exc}")


def handle_node_alarm_transition(node_uuid: str, payload: dict[str, Any]) -> None:
    """处理边沿告警事件：首次触发创建事件、持续触发追加阶段、恢复时结束事件，并在提交后联动邮件与大屏。

    Args:
        node_uuid: 节点 UUID，为空时从 payload 的 node_uuid 字段解析。
        payload: 告警载荷（channel、active、value、threshold）。
    """
    from src.apps.group.manager.models import NodeGroupMembership
    from src.apps.message.api.message import send_email
    from src.apps.message.models import MessageBody
    from src.apps.node_manager.models import Node, Node_Event
    from src.apps.screen.utils import screenUtil

    resolved_uuid = str(node_uuid or payload.get("node_uuid") or "").strip()
    channel = str(payload.get("channel") or "unknown").strip()
    active = bool(payload.get("active", payload.get("to_state") == "alerting"))
    value = payload.get("value")
    threshold = payload.get("threshold")
    event_type = f"gateway_alarm:{channel}"[:128]
    now = timezone.now()

    with transaction.atomic():
        node = Node.objects.select_for_update().filter(uuid=resolved_uuid).first()
        if node is None:
            return
        open_event = Node_Event.objects.select_for_update().filter(
            node=node, type=event_type, end_time=None,
        ).first()

        if active:
            desc = f"告警通道 {channel} 当前值 {value} 超过阈值 {threshold}"
            if open_event is None:
                open_event = Node_Event.objects.create(
                    node=node, type=event_type, description=desc, level="Warning",
                )
                created_new = True
            else:
                phase = Node_Event.EventPhase.objects.create(
                    title="阈值持续触发", description=desc,
                )
                open_event.phase.add(phase)
                created_new = False
            should_email = created_new
        else:
            if open_event is None:
                return
            open_event.end_time = now
            open_event.save(update_fields=["end_time", "update_time"])
            should_email = True

        has_open = Node_Event.objects.filter(node=node, end_time=None).exists()
        membership = NodeGroupMembership.objects.filter(node=node, primary=True).select_related("group").first()
        node_group = membership.group if membership else None
        node_name = node.name

        open_event_id = open_event.id

        def _after_commit() -> None:
            """事务提交后的联动：发布插件事件、清理大屏告警状态并发送告警邮件。"""
            _publish_plugin_event(
                "node.alarm" if active else "node.alarm_resolved",
                {
                    "node_uuid": resolved_uuid,
                    "channel": channel,
                    "value": value,
                    "threshold": threshold,
                    "event_id": open_event_id,
                },
            )
            if not active and not has_open:
                try:
                    screenUtil.remove_alarming(resolved_uuid)
                except Exception:
                    pass
            if should_email and node_group is not None:
                ts_str = datetime.fromtimestamp(time.time(), tz=timezone.get_current_timezone()).strftime("%Y-%m-%d %H:%M:%S")
                title = f"节点：{node_name}告警触发！" if active else f"节点：{node_name}告警结束！"
                content = f"节点：{node_name}<br>通道：{channel}<br>当前值：{value} (阈值：{threshold})<br>时间：{ts_str}"
                try:
                    send_email(MessageBody(title=title, content=content, node_groups=node_group))
                except Exception as exc:
                    Log.warning(f"[GatewayEvents] 发送告警邮件失败 node={resolved_uuid}: {exc}")

        transaction.on_commit(_after_commit)
