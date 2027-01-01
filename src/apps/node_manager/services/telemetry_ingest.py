"""节点上报的解析、事务性持久化与遥测处理入口。"""
from __future__ import annotations

from asgiref.sync import sync_to_async
from django.db import transaction

from src.apps.node_manager.models import Node, Node_BaseInfo, Node_DiskPartition, NodeSystemProfile
from src.apps.node_manager.services.telemetry_schemas import (
    NodeRefreshInfoPayload,
    parse_node_refresh_info_payload,
    parse_telemetry_payload,
)
from src.apps.node_manager.utils.nodeUtil import dedupe_disk_partitions, update_hardware
from src.util.datetime_utils import parse_datetime_as_aware
from src.util.logger import Log


@sync_to_async
def _persist_refresh_info(node_pk: object, payload: NodeRefreshInfoPayload, boot_time) -> None:
    """在一个事务内同步基础信息及其分区列表。"""
    with transaction.atomic():
        node = Node.objects.select_for_update().get(pk=node_pk)
        base_info = Node_BaseInfo.objects.select_for_update().get(node=node)
        base_info.system = payload.system
        base_info.system_release = payload.system_release
        base_info.system_build_version = payload.system_build_version
        base_info.hostname = payload.hostname
        base_info.boot_time = boot_time
        base_info.architecture = payload.architecture
        base_info.core_count = payload.core_count
        base_info.processor_count = payload.processor_count
        base_info.memory_total = payload.memory_total
        update_hardware(base_info, payload.cpu_model, payload.storage_total_bytes, payload.storage_free_bytes, payload.disks)

        if payload.disks is not None:
            # 同一设备可被多次挂载（bind mount），每个设备只同步一条记录。
            disks = dedupe_disk_partitions(payload.disks)
            devices = [item["device"] for item in disks]
            existing = {
                disk.device: disk
                for disk in Node_DiskPartition.objects.select_for_update().filter(node=node)
            }
            Node_DiskPartition.objects.filter(node=node).exclude(device__in=devices).delete()
            persisted_disks = []
            for item in disks:
                disk = existing.get(item["device"])
                if disk is None:
                    disk = Node_DiskPartition(node=node, device=item["device"])
                    disk.mount_point = item["mount_point"]
                    disk.fs_type = item["fs_type"]
                    disk.total = item["total"]
                    disk.used = item["used"]
                    disk.save()
                elif (
                    disk.mount_point != item["mount_point"]
                    or disk.fs_type != item["fs_type"]
                    or disk.total != item["total"]
                    or disk.used != item["used"]
                ):
                    disk.mount_point = item["mount_point"]
                    disk.fs_type = item["fs_type"]
                    disk.total = item["total"]
                    disk.used = item["used"]
                    disk.save()
                persisted_disks.append(disk)
            base_info.disk_list.set(persisted_disks)

        base_info.save()
        # node.info_updated：事务提交后按节流广播（节点高频刷新基础信息，
        # 只在实际变化时通知插件），提交后发布避免读到未提交数据。
        _publish_node_info_updated_on_commit(node, payload)
        if payload.system_profile is not None:
            profile = payload.system_profile
            NodeSystemProfile.objects.update_or_create(
                node=node,
                defaults={
                    "os_family": str(profile["os_family"]), "product_name": str(profile["product_name"]),
                    "version": str(profile["version"]), "build_version": str(profile["build_version"]),
                    "architecture": str(profile["architecture"]), "system_role": str(profile["system_role"]), "linux_id": str(profile["linux_id"]),
                    "id_like": list(profile["id_like"]), "version_id": str(profile["version_id"]),
                    "version_codename": str(profile["version_codename"]), "pretty_name": str(profile["pretty_name"]),
                    "init_system": str(profile["init_system"]), "package_manager": str(profile["package_manager"]),
                    "openwrt_target":str(profile.get("openwrt_target",""))[:96],"openwrt_arch":str(profile.get("openwrt_arch",""))[:48],"kernel_vermagic":str(profile.get("kernel_vermagic",""))[:128],
                    "execution_identity": str(profile["execution_identity"]), "elevated": bool(profile["elevated"]),
                    "supports_sudo": bool(profile["supports_sudo"]), "capabilities": list(profile["capabilities"]),
                    "support_state": str(profile["support_state"]),
                    "reboot_required": bool(profile["reboot_required"]),
                    "windows_update_api_supported": bool(profile.get("windows_update_api_supported", False)),
                    "windows_update_service_state": str(profile.get("windows_update_service_state", "")),
                    "windows_update_policy_state": str(profile.get("windows_update_policy_state", "")),
                    "windows_update_wsus_managed": bool(profile.get("windows_update_wsus_managed", False)),
                },
            )


def _publish_node_info_updated_on_commit(node: Node, payload: NodeRefreshInfoPayload) -> None:
    """事务提交后广播 ``node.info_updated``（节流 60s、非阻断）。

    ``node:refresh_info`` 上报高频到达，按节点粒度的 Redis 节流键控制
    广播频率：丢失只会推迟一条事件，无正确性影响。
    """
    from django.core.cache import cache

    from src.apps.core.events.host_publish import host_publish_plugin_event
    from src.util.cache_keys import CACHE_PREFIX_NODE_INFO_EVENT, CACHE_TTL_NODE_INFO_EVENT

    node_uuid = str(node.uuid)

    def _announce() -> None:
        """按节点节流广播 node.info_updated；失败仅记日志、不阻断主流程。"""
        try:
            key = CACHE_PREFIX_NODE_INFO_EVENT + node_uuid
            if not cache.add(key, True, timeout=CACHE_TTL_NODE_INFO_EVENT):
                return
            host_publish_plugin_event("node.info_updated", {
                "node_uuid": node_uuid,
                "hostname": payload.hostname,
                "system": payload.system,
                "system_release": payload.system_release,
                "architecture": payload.architecture,
                "core_count": payload.core_count,
                "memory_total": payload.memory_total,
            })
        except Exception as exc:
            # 事件失败不得影响遥测主流程
            Log.warning(f"node.info_updated 广播失败 node={node_uuid}: {exc}")

    transaction.on_commit(_announce)


def _update_cached_base_info(base_info: Node_BaseInfo, payload: NodeRefreshInfoPayload, boot_time) -> None:
    """保持 consumer 缓存的基础信息与事务提交后的数据库一致。"""
    base_info.system = payload.system
    base_info.system_release = payload.system_release
    base_info.system_build_version = payload.system_build_version
    base_info.hostname = payload.hostname
    base_info.boot_time = boot_time
    base_info.architecture = payload.architecture
    base_info.core_count = payload.core_count
    base_info.processor_count = payload.processor_count
    base_info.memory_total = payload.memory_total
    update_hardware(base_info, payload.cpu_model, payload.storage_total_bytes, payload.storage_free_bytes, payload.disks)


class TelemetryIngestService:
    """节点遥测与基础信息上报的唯一服务入口。"""

    def __init__(self, consumer: object, node_uuid: str):
        """记录 consumer 实例与节点 UUID。"""
        self._consumer = consumer
        self._node_uuid = node_uuid

    async def handle_refresh_info(self, data: dict) -> None:
        """严格校验节点基础信息上报后，原子更新节点基础信息。"""
        payload, errors = parse_node_refresh_info_payload(data)
        if errors or payload is None:
            Log.warning(f"节点 {self._node_uuid} 基础信息校验失败: {errors[:3]}")
            return

        boot_time = parse_datetime_as_aware(payload.boot_time)
        if payload.boot_time is not None and boot_time is None:
            Log.warning(f"节点 {self._node_uuid} 上报的启动时间格式非法")
            return

        scope_map = vars(self._consumer) if self._consumer is not None else {}
        node = scope_map.get("_node_client__node")
        base_info = scope_map.get("_node_client__node_base_info")
        if not node or not base_info:
            return
        try:
            await _persist_refresh_info(node.pk, payload, boot_time)
        except Exception as exc:
            Log.error(f"刷新节点信息失败: {type(exc).__name__}: {exc}")
            return
        _update_cached_base_info(base_info, payload, boot_time)

    async def handle_upload_running_data(self, data: dict) -> None:
        """校验运行遥测载荷（实时遥测已由 Go 网关直接写 TDengine/Redis）。"""
        payload, errors = parse_telemetry_payload(data)
        if errors or payload is None:
            Log.warning(f"节点 {self._node_uuid} 遥测数据校验失败: {errors[:3]}")
            return
