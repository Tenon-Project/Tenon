"""节点资产清单采集与落库：硬件/系统清单与软件包清单的校验、去重与变更检测。"""
from __future__ import annotations
from datetime import timedelta
import hashlib, json, re, uuid
from django.db import transaction
from django.db.models import Q
from django.utils import timezone
from src.apps.node_manager.models import Node, Node_BaseInfo, NodeInventoryChange, NodeInventorySnapshot, NodeMaintenanceWindow, NodePackageChange, NodePackageSnapshot
from src.apps.node_manager.rpc import default_diagnostics_rpc
from src.apps.core.audit.publisher import default_audit_publisher

MAX_PACKAGE_COUNT = 10_000
MAX_PACKAGE_NAME = 256
MAX_PACKAGE_VERSION = 256
INVENTORY_CONTEXT_WINDOW_SECONDS = 24 * 60 * 60
MAX_INVENTORY_ITEMS = 128
IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")
INVENTORY_FIELDS = frozenset({
    "hostname", "system", "release", "kernel", "architecture", "cpu_count", "agent_version",
    "cpu", "memory_total_bytes", "disks", "network_interfaces", "gpus", "mig_enabled",
    "container_runtime", "security_capabilities", "time_synchronization_state", "collection_partial",
})
SECURITY_SAFE_FLAGS = frozenset({
    "artifact_upload", "diagnostic_collect", "gpu_health_collect", "inventory_collect",
    "package_inventory_collect", "network_diagnose", "system_maintenance", "node_upgrade",
})
# 加速器清单中所有允许的文本字段及其长度上限；未列出的字段一律拒绝。
GPU_INVENTORY_TEXT_FIELDS = {
    "vendor": 64,
    "accelerator_backend": 64,
    "architecture": 64,
    "generation": 64,
    "sdk_family": 64,
    "sdk_version": 64,
    "compute_capability": 64,
}
GPU_INVENTORY_FIELDS = frozenset({"name", "memory_mib", "driver_version"}) | frozenset(
    GPU_INVENTORY_TEXT_FIELDS
)


class InventoryCollectionError(Exception):
    """清单采集流程中的业务错误，携带错误码与 HTTP 状态码。"""

    def __init__(self, code: str, message: str, http_status: int = 400):
        """保存错误码、错误信息与 HTTP 状态码。"""
        super().__init__(message)
        self.code, self.message, self.http_status = code, message, http_status


def _maintenance_context(node_uuid: str) -> dict[str, str]:
    """只附带稳定的维护标识，使普通维护引起的清单变化可被解释。"""
    cutoff = timezone.now() - timedelta(seconds=INVENTORY_CONTEXT_WINDOW_SECONDS)
    window = (
        NodeMaintenanceWindow.objects.select_related("cluster_run")
        .filter(node_id=node_uuid)
        .filter(
            Q(status__in=NodeMaintenanceWindow.ACTIVE_STATUSES)
            | Q(status=NodeMaintenanceWindow.Status.COMPLETED, completed_at__gte=cutoff)
        )
        .order_by("-completed_at", "-started_at", "-requested_at")
        .first()
    )
    if window is None:
        return {}
    return {
        "maintenance_window_id": str(window.window_id),
        "maintenance_status": window.status,
        "cluster_run_id": str(window.cluster_run_id or ""),
    }


def _bounded_text(value: object, maximum: int) -> str | None:
    """值是不超过长度上限的字符串时原样返回，否则返回 None。"""
    return value if isinstance(value, str) and len(value) <= maximum else None


def _bounded_int(value: object, maximum: int) -> int | None:
    """值是 [0, maximum] 范围内整数（排除 bool）时原样返回，否则返回 None。"""
    return value if isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= maximum else None


def _normalize_inventory(result: object) -> dict[str, object] | None:
    """校验并归一化硬件/系统清单结果，拒绝未知字段与越界值。

    Args:
        result: 节点回传的清单结果对象。

    Returns:
        归一化后的清单字典；形状或取值非法时返回 None。
    """
    if not isinstance(result, dict) or set(result) - INVENTORY_FIELDS:
        return None
    normalized: dict[str, object] = {}
    for field, maximum in {
        "hostname": 255, "system": 64, "release": 128, "kernel": 256,
        "architecture": 64, "agent_version": 64, "time_synchronization_state": 32,
    }.items():
        if field in result:
            value = _bounded_text(result[field], maximum)
            if value is None:
                return None
            normalized[field] = value
    for field, maximum in {"cpu_count": 65536, "memory_total_bytes": 1 << 60}.items():
        if field in result:
            value = _bounded_int(result[field], maximum)
            if value is None:
                return None
            normalized[field] = value
    if "collection_partial" in result:
        if not isinstance(result["collection_partial"], bool):
            return None
        normalized["collection_partial"] = result["collection_partial"]
    if "mig_enabled" in result:
        if not isinstance(result["mig_enabled"], bool):
            return None
        normalized["mig_enabled"] = result["mig_enabled"]
    if "cpu" in result:
        cpu = result["cpu"]
        if not isinstance(cpu, dict) or set(cpu) - {"model", "physical_count", "logical_count"}:
            return None
        model = _bounded_text(cpu.get("model", ""), 256)
        physical = _bounded_int(cpu.get("physical_count", 0), 65536)
        logical = _bounded_int(cpu.get("logical_count", 0), 65536)
        if model is None or physical is None or logical is None:
            return None
        normalized["cpu"] = {"model": model, "physical_count": physical, "logical_count": logical}
    if "disks" in result:
        disks = result["disks"]
        if not isinstance(disks, list) or len(disks) > MAX_INVENTORY_ITEMS:
            return None
        normalized_disks: list[dict[str, object]] = []
        for item in disks:
            if isinstance(item, str):
                mountpoint = _bounded_text(item, 256)
                if mountpoint is None:
                    return None
                normalized_disks.append({"device": "", "mountpoint": mountpoint, "fstype": "", "total_bytes": 0})
                continue
            if not isinstance(item, dict) or set(item) - {"device", "mountpoint", "fstype", "total_bytes"}:
                return None
            device = _bounded_text(item.get("device", ""), 256)
            mountpoint = _bounded_text(item.get("mountpoint", ""), 256)
            fstype = _bounded_text(item.get("fstype", ""), 64)
            total = _bounded_int(item.get("total_bytes", 0), 1 << 60)
            if device is None or mountpoint is None or fstype is None or total is None:
                return None
            normalized_disks.append({"device": device, "mountpoint": mountpoint, "fstype": fstype, "total_bytes": total})
        normalized["disks"] = normalized_disks
    if "network_interfaces" in result:
        interfaces = result["network_interfaces"]
        if not isinstance(interfaces, list) or len(interfaces) > MAX_INVENTORY_ITEMS:
            return None
        normalized_interfaces: list[dict[str, object]] = []
        for item in interfaces:
            if isinstance(item, str):
                name = _bounded_text(item, 128)
                if name is None:
                    return None
                normalized_interfaces.append({"name": name, "mac": "", "speed_mbps": 0, "is_up": False})
                continue
            if not isinstance(item, dict) or set(item) - {"name", "mac", "speed_mbps", "is_up"}:
                return None
            name = _bounded_text(item.get("name", ""), 128)
            mac = _bounded_text(item.get("mac", ""), 64)
            speed = _bounded_int(item.get("speed_mbps", 0), 10_000_000)
            is_up = item.get("is_up", False)
            if name is None or mac is None or speed is None or not isinstance(is_up, bool):
                return None
            normalized_interfaces.append({"name": name, "mac": mac, "speed_mbps": speed, "is_up": is_up})
        normalized["network_interfaces"] = normalized_interfaces
    if "gpus" in result:
        gpus = result["gpus"]
        if not isinstance(gpus, list) or len(gpus) > MAX_INVENTORY_ITEMS:
            return None
        normalized_gpus: list[dict[str, object]] = []
        for item in gpus:
            if not isinstance(item, dict) or set(item) - GPU_INVENTORY_FIELDS:
                return None
            name = _bounded_text(item.get("name", ""), 256)
            memory = _bounded_int(item.get("memory_mib", 0), 10_000_000)
            driver = _bounded_text(item.get("driver_version", ""), 128)
            if name is None or memory is None or driver is None:
                return None
            normalized_gpu: dict[str, object] = {
                "name": name, "memory_mib": memory, "driver_version": driver,
            }
            # 厂商与后端标识决定展示与调度语义，必须逐字段收紧长度。
            for field, maximum in GPU_INVENTORY_TEXT_FIELDS.items():
                if field not in item:
                    continue
                value = _bounded_text(item[field], maximum)
                if value is None:
                    return None
                normalized_gpu[field] = value
            normalized_gpus.append(normalized_gpu)
        normalized["gpus"] = normalized_gpus
    if "container_runtime" in result:
        runtime = result["container_runtime"]
        if not isinstance(runtime, dict) or set(runtime) - {"name", "version"}:
            return None
        name = _bounded_text(runtime.get("name", ""), 64)
        version = _bounded_text(runtime.get("version", ""), 128)
        if name is None or version is None:
            return None
        normalized["container_runtime"] = {"name": name, "version": version}
    if "security_capabilities" in result:
        security = result["security_capabilities"]
        if not isinstance(security, dict) or set(security) != {"panel_tls", "require_mtls", "signed_actions", "safe_flags"}:
            return None
        flags = security.get("safe_flags")
        if not isinstance(flags, dict) or set(flags) - SECURITY_SAFE_FLAGS or any(not isinstance(value, bool) for value in flags.values()):
            return None
        if any(not isinstance(security.get(field), bool) for field in ("panel_tls", "require_mtls", "signed_actions")):
            return None
        normalized["security_capabilities"] = {
            "panel_tls": security["panel_tls"], "require_mtls": security["require_mtls"],
            "signed_actions": security["signed_actions"], "safe_flags": dict(flags),
        }
    return normalized

def _request_collection(*, node, actor, request, action: str, collection_kind: str, idempotency_key: str) -> str:
    """校验节点状态后下发清单采集请求并写入审计。

    Args:
        node: 目标节点对象。
        actor: 发起操作的用户。
        request: 当前 HTTP 请求（用于审计关联）。
        action: 节点动作标识。
        collection_kind: 采集类别名称（硬件与系统 / 软件包）。
        idempotency_key: 幂等键。

    Returns:
        本次采集的请求标识（由节点、用户、类别与幂等键确定性派生）。

    Raises:
        InventoryCollectionError: 幂等键非法、节点不存在/离线或协议版本不足时抛出。
    """
    if not IDEMPOTENCY_RE.fullmatch(idempotency_key):
        raise InventoryCollectionError("INVENTORY_IDEMPOTENCY_KEY_INVALID", "节点清单采集幂等键非法")
    required_protocol = 16 if action == "node:inventory_collect" else 17
    current_node = Node.objects.filter(uuid=node.uuid).first()
    if current_node is None:
        raise InventoryCollectionError("NODE_NOT_FOUND", "节点不存在", 404)
    if not Node_BaseInfo.objects.filter(node=current_node, online=True).exists():
        raise InventoryCollectionError("NODE_OFFLINE", "节点当前离线，无法采集清单", 409)
    if current_node.protocol_version < required_protocol:
        raise InventoryCollectionError("NODE_PROTOCOL_UNSUPPORTED", "节点 Agent 不支持当前清单采集协议", 409)
    request_id = str(uuid.uuid5(
        uuid.NAMESPACE_URL,
        f"node-inventory:{current_node.uuid}:{actor.pk}:{collection_kind}:{idempotency_key}",
    ))
    node_uuid_str = str(current_node.uuid)
    if action == "node:inventory_collect":
        res = default_diagnostics_rpc.collect_inventory(
            node_uuid_str,
            request_id=request_id,
            actor_user_id=getattr(actor, "pk", None),
        )
        handle_inventory_result(node_uuid_str, res)
    else:
        res = default_diagnostics_rpc.collect_package_inventory(
            node_uuid_str,
            request_id=request_id,
            actor_user_id=getattr(actor, "pk", None),
        )
        handle_package_inventory_result(node_uuid_str, res)
    default_audit_publisher.write(
        action_id="node_manager.inventory_collected",
        actor=actor,
        request=request,
        node=current_node,
        target_type="node_inventory_collection",
        target_id=request_id,
        related_node_uuid=node_uuid_str,
        content=f"下发节点{collection_kind}清单采集",
        payload={"collection_kind": collection_kind, "request_id": request_id},
        idempotency_key=f"node-inventory:{current_node.uuid}:{request_id}:requested",
    )
    return request_id


def request_inventory(*, node, actor, request, idempotency_key: str) -> str:
    """下发硬件与系统清单采集请求，返回请求标识。"""
    return _request_collection(node=node, actor=actor, request=request, action="node:inventory_collect", collection_kind="硬件与系统", idempotency_key=idempotency_key)


def request_package_inventory(*, node, actor, request, idempotency_key: str) -> str:
    """下发软件包清单采集请求，返回请求标识。"""
    return _request_collection(node=node, actor=actor, request=request, action="node:package_inventory_collect", collection_kind="软件包", idempotency_key=idempotency_key)

def handle_inventory_result(node_uuid: str, data: dict) -> None:
    """处理节点回传的硬件/系统清单结果：校验、去重、落快照并记录字段变更。

    相同请求标识或相同内容哈希的结果被忽略；与当前快照不同的字段写入
    ``NodeInventoryChange`` 并附带维护上下文。
    """
    if not data.get("ok"):
        return
    try:
        request_id = uuid.UUID(str(data.get("request_id") or ""))
    except (TypeError, ValueError, AttributeError):
        return
    inventory = _normalize_inventory(data.get("result"))
    if inventory is None:
        return
    encoded = json.dumps(inventory, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    if len(encoded) > 131072: return
    digest = hashlib.sha256(encoded.encode()).hexdigest()
    with transaction.atomic():
        if NodeInventorySnapshot.objects.select_for_update().filter(request_id=request_id).exists():
            return
        current_snapshots = list(
            NodeInventorySnapshot.objects.select_for_update()
            .filter(node_id=node_uuid, is_current=True)
            .order_by("-collected_at")
        )
        current = current_snapshots[0] if current_snapshots else None
        if current and current.content_sha256 == digest:
            NodeInventorySnapshot.objects.filter(node_id=node_uuid, is_current=True).exclude(snapshot_id=current.snapshot_id).update(is_current=False)
            return
        snapshot = NodeInventorySnapshot.objects.create(node_id=node_uuid, request_id=request_id, content_sha256=digest, inventory=inventory)
        if current:
            NodeInventorySnapshot.objects.filter(node_id=node_uuid, is_current=True).exclude(snapshot_id=snapshot.snapshot_id).update(is_current=False)
            maintenance_context = _maintenance_context(node_uuid)
            for field in sorted(set(current.inventory) | set(inventory)):
                before, after = current.inventory.get(field), inventory.get(field)
                if before != after:
                    NodeInventoryChange.objects.create(
                        node_id=node_uuid,
                        snapshot=snapshot,
                        field=field,
                        before={"value": before},
                        after={"value": after},
                        severity="warning" if field in {"memory_total_bytes", "kernel", "gpus", "accelerators", "disks"} else "info",
                        maintenance_context=maintenance_context,
                    )


def _normalize_package_result(result: object) -> dict[str, object] | None:
    """校验并归一化软件包清单结果，拒绝未知字段与越界值并按名称排序。

    Args:
        result: 节点回传的软件包清单结果对象。

    Returns:
        归一化后的结果字典；形状或取值非法时返回 None。
    """
    if not isinstance(result, dict) or set(result) - {
        "platform", "package_manager", "agent_version", "reboot_required", "truncated", "packages",
    }:
        return None
    platform = result.get("platform")
    manager = result.get("package_manager")
    agent_version = result.get("agent_version", "")
    packages = result.get("packages")
    if (
        not isinstance(platform, str) or not platform or len(platform) > 32
        or not isinstance(manager, str) or not manager or len(manager) > 32
        or not isinstance(agent_version, str) or len(agent_version) > 64
        or not isinstance(result.get("reboot_required"), bool)
        or not isinstance(result.get("truncated"), bool)
        or not isinstance(packages, list) or len(packages) > MAX_PACKAGE_COUNT
    ):
        return None
    normalized: list[dict[str, str]] = []
    for item in packages:
        if not isinstance(item, dict) or set(item) != {"name", "version", "source"}:
            return None
        name, version, source = item["name"], item["version"], item["source"]
        if (
            not isinstance(name, str) or not name or len(name) > MAX_PACKAGE_NAME
            or not isinstance(version, str) or not version or len(version) > MAX_PACKAGE_VERSION
            or not isinstance(source, str) or not source or len(source) > 32
        ):
            return None
        normalized.append({"name": name, "version": version, "source": source})
    normalized.sort(key=lambda item: (item["name"], item["version"], item["source"]))
    return {
        "platform": platform,
        "package_manager": manager,
        "agent_version": agent_version,
        "reboot_required": result["reboot_required"],
        "truncated": result["truncated"],
        "packages": normalized,
    }


def handle_package_inventory_result(node_uuid: str, data: dict) -> None:
    """处理节点回传的软件包清单结果：校验、去重、落快照并记录包变更。

    相同请求标识或相同内容哈希的结果被忽略；与当前快照的差异按新增、
    移除、版本变更分类写入 ``NodePackageChange`` 并附带维护上下文。
    """
    if not data.get("ok"):
        return
    try:
        request_id = uuid.UUID(str(data.get("request_id") or ""))
    except (TypeError, ValueError, AttributeError):
        return
    result = _normalize_package_result(data.get("result"))
    if result is None:
        return
    encoded = json.dumps(result, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    digest = hashlib.sha256(encoded.encode()).hexdigest()
    with transaction.atomic():
        if NodePackageSnapshot.objects.select_for_update().filter(request_id=request_id).exists():
            return
        current_snapshots = list(
            NodePackageSnapshot.objects.select_for_update()
            .filter(node_id=node_uuid, is_current=True)
            .order_by("-collected_at")
        )
        current = current_snapshots[0] if current_snapshots else None
        if current and current.content_sha256 == digest:
            NodePackageSnapshot.objects.filter(node_id=node_uuid, is_current=True).exclude(snapshot_id=current.snapshot_id).update(is_current=False)
            return
        snapshot = NodePackageSnapshot.objects.create(
            node_id=node_uuid,
            request_id=request_id,
            platform=result["platform"],
            package_manager=result["package_manager"],
            agent_version=result["agent_version"],
            content_sha256=digest,
            packages=result["packages"],
            truncated=result["truncated"],
            reboot_required=result["reboot_required"],
        )
        if current:
            previous = {(item["name"], item["source"]): item["version"] for item in current.packages}
            incoming = {(item["name"], item["source"]): item["version"] for item in result["packages"]}
            maintenance_context = _maintenance_context(node_uuid)
            changes: list[NodePackageChange] = []
            for package_name, source in sorted(set(previous) | set(incoming)):
                before_version, after_version = previous.get((package_name, source), ""), incoming.get((package_name, source), "")
                if before_version == after_version:
                    continue
                kind = (
                    NodePackageChange.ChangeKind.ADDED if not before_version
                    else NodePackageChange.ChangeKind.REMOVED if not after_version
                    else NodePackageChange.ChangeKind.VERSION_CHANGED
                )
                changes.append(NodePackageChange(
                    node_id=node_uuid,
                    snapshot=snapshot,
                    kind=kind,
                    package_name=package_name,
                    source=source,
                    before_version=before_version,
                    after_version=after_version,
                    maintenance_context=maintenance_context,
                ))
            NodePackageChange.objects.bulk_create(changes, batch_size=500)
            NodePackageSnapshot.objects.filter(node_id=node_uuid, is_current=True).exclude(snapshot_id=snapshot.snapshot_id).update(is_current=False)
