"""Panel 侧磁盘与存储治理编排。

三个入口：只读采集（幂等下发）、受控操作（tier 门控 + 审批 + OTP）、
数据根目录切换。所有落库在 ``transaction.atomic`` 内，WS 推送与审计放在
``transaction.on_commit`` 之后，避免事务内做外部副作用。
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import uuid
from dataclasses import dataclass
from datetime import timedelta

from django.db import IntegrityError, transaction
from django.utils import timezone

from src.apps.core.realtime.gateway_client import GatewayRpcError
from src.apps.node_manager.models import (
    Node,
    Node_BaseInfo,
    NodeStorageConfig,
    NodeStorageCredential,
    NodeStorageDataRootChange,
    NodeStorageHealth,
    NodeStorageInventory,
    NodeStorageOperation,
    NodeStorageReservation,
)
from src.apps.node_manager.rpc import default_docker_rpc, default_storage_rpc
from src.util.logger import Log


STORAGE_ACTION = "node:storage_operation"
STORAGE_INVENTORY_ACTION = "node:storage_inventory_collect"
STORAGE_CONFIG_ACTION = "node:storage_config_set"
STORAGE_DOCKER_PRUNE_ACTION = "node:docker_builder_prune"
STORAGE_CREDENTIAL_ACTION = "node:storage_credential_put"
REQUIRED_PROTOCOL_VERSION = 27
OPERATION_TIMEOUT = timedelta(minutes=30)
MAX_REPORT_BYTES = 1024 * 1024
MAX_DEVICES = 64
MAX_PARTITIONS_PER_DEVICE = 128
SNAPSHOT_KEEP = 10
_IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9_.:-]{1,96}$")
#: Windows 绝对路径（``C:\dir`` / ``C:/dir``）与 UNC（``\\server\share``）。
#: 盘符路径不以 ``/`` 开头，只认 ``/`` 会把合法的 Windows 数据根判成相对路径。
_WINDOWS_ABS_RE = re.compile(r"^[A-Za-z]:[\\/]")


def _same_path(first: str, second: str, *, platform: str = "") -> bool:
    """判断两个路径是否指向同一位置。

    ``platform`` 是**目标节点**的平台（``linux`` / ``windows`` / ``macos``），
    为空时按本机 ``os.name`` 推断。必须按目标节点判定，不能按面板所在主机：
    POSIX 面板管理 Windows 节点时，用 POSIX 语义会把 ``C:\\Data`` 与
    ``c:/data`` 判成两个不同目录，回执核对因此永远收敛不到一起。

    平台语义差异：
    - 反斜杠视作分隔符只在 Windows 语义下成立；POSIX 上 ``a\\b`` 是合法的
      单段文件名，替换成 ``a/b`` 会把两个不同目录判成同一个；
    - 大小写折叠同理，POSIX 上 ``/Data`` 与 ``/data`` 是两个目录。

    除分隔符与大小写差异，还要消除**等价别名**：重复分隔符（``/mnt//data``）、
    中间的分隔符（``/mnt/`` + ``/data``）、以及 ``.`` 段。这些写法在节点侧
    会解析到同一个目录，面板若判成不同目录，同根短路与幂等回查都会失效。
    不处理 ``..``——数据根校验已在入口拒绝它，这里静默折叠会让非法路径
    绕过校验。
    """
    windows_semantics = (
        platform == "windows" if platform else os.name != "posix"
    )

    def _collapse(text: str, separator: str) -> str:
        """折叠分隔符与 ``.`` 段，保留绝对路径的前导分隔符。"""
        absolute = text.startswith(separator)
        parts: list[str] = []
        for segment in text.split(separator):
            if not segment or segment == ".":
                continue
            parts.append(segment)
        joined = separator.join(parts)
        if absolute:
            return separator + joined
        return joined or "."

    def _normalize(value: str) -> str:
        """按目标平台语义归一路径：Windows 折叠分隔符并折大小写，POSIX 仅折叠 ``/``。"""
        text = str(value or "").strip()
        if not windows_semantics:
            # POSIX：只按 `/` 归一，不动反斜杠、不折大小写。
            return _collapse(text, "/")
        # Windows：反斜杠与正斜杠等价，且大小写不敏感。
        return _collapse(text.replace("\\", "/").lower(), "/")

    return _normalize(first) == _normalize(second)


#: ``Node_BaseInfo.system`` 里的系统名 → 存储平台标识。
#: 节点上报的是 ``platform.system()``（``Windows`` / ``Linux`` / ``Darwin``），
#: 与存储清单里的 ``windows`` / ``linux`` / ``macos`` 不是同一套字面量。
_SYSTEM_TO_PLATFORM = {
    "windows": "windows",
    "linux": "linux",
    "darwin": "macos",
    "macos": "macos",
    "mac os x": "macos",
}


def _platform_from_system(system: object) -> str:
    """把节点上报的系统名归一成存储平台标识；无法识别返回空串。"""
    text = str(system or "").strip().lower()
    if not text:
        return ""
    mapped = _SYSTEM_TO_PLATFORM.get(text)
    if mapped:
        return mapped
    # ``Windows Server 2022`` / ``Linux 5.15`` 这类带版本的长串：按前缀判族。
    for name in ("windows", "linux", "darwin", "macos"):
        if text.startswith(name):
            return _SYSTEM_TO_PLATFORM[name]
    return ""


def _node_platform(node: Node) -> str:
    """取目标节点的平台标识（``linux`` / ``windows`` / ``macos``）。

    优先用存储清单里的 ``platform``（最精确，来自真实采集）。**没有清单时
    必须回退节点基础信息里的系统名**：路径归一语义决定"``C:\\Data`` 与
    ``c:/data`` 是否同根"，按 POSIX 判定会让一条完全正确的 Windows 回执被
    写成 ``ROOT_MISMATCH``。没有清单不等于平台未知——节点的系统名一直在
    上报，只有连它都没有时才退回本机推断。
    """
    snapshot = (
        NodeStorageInventory.objects.filter(node=node, is_current=True)
        .order_by("-collected_at")
        .values_list("platform", flat=True)
        .first()
    )
    mapped = str(snapshot or "").strip()
    if mapped:
        return mapped
    system = (
        Node_BaseInfo.objects.filter(node=node)
        .values_list("system", flat=True)
        .first()
    )
    return _platform_from_system(system)


def _is_stale_receipt(config: NodeStorageConfig, change: NodeStorageDataRootChange) -> bool:
    """回执的提交时间是否早于已生效变更（乱序旧回执）。

    活动指针被上一次成功后清空，此时晚到的**更旧**回执仍满足
    ``active_change_id is None``，会把 ``applied_root`` 改回旧根。直接回执与
    重连对账两条路径必须共用这一判据，否则修了一条另一条照样倒退。

    Args:
        config: 当前配置行（已加行锁）。
        change: 待应用的变更。

    Returns:
        bool: True 表示这是一条应当忽略的旧回执。
    """
    if change.submitted_at is None:
        return False
    if config.applied_change_at is not None:
        return change.submitted_at < config.applied_change_at
    # 升级前的配置行没有代际字段（迁移 0066 之前写入的 applied_root）。
    # 不能直接放行（Codex 判过"不可接受"），也不能用 ``updated_at`` 当上界
    # （每次保存都在变，会把所有回执判旧）。正解是**据当前生效根回填**：
    # 取目标根与 ``applied_root`` 相同的最新成功变更的提交时间作下界。
    #
    # 这里**不写库**：本函数是纯判据，被两个回执路径共用；回填由调用方在
    # 自己的保存里一并落盘，避免"判据函数偷偷改状态"。
    watermark = _backfill_applied_change_at(config)
    if watermark is None:
        # 找不到可回填的证据（例如生效根不是由本变更表产生的）：无从判断
        # 谁是旧回执，保持放行，避免把合法回执全部挡掉。
        return False
    return change.submitted_at < watermark


def _backfill_applied_change_at(
    config: NodeStorageConfig, *, platform: str = "",
) -> "timezone.datetime | None":
    """据当前生效根推断代际下界（升级兼容，只读不写）。

    升级前的部署没有 ``applied_change_at``，此时无法用代际判断迟到回执的
    新旧。用"目标根与当前 ``applied_root`` 一致的最新成功变更"的提交时间
    作为下界——那是当前生效根确实生效的时刻，更早的回执必然是旧的。

    Args:
        config: 配置行（调用方须已持有行锁）。

    Returns:
        可用的代际下界；无可靠证据时返回 None。
    """
    applied_root = str(config.applied_root or "").strip()
    if not applied_root:
        return None
    # 平台由调用方传入，避免每条回执都重复查一次节点平台（N+1）。
    platform = platform or _node_platform(config.node)
    # **不能只取最近 N 条**：匹配当前生效根的那条可能被更多更新的成功变更
    # 挤出窗口（子代理第 6 轮实测 55 条即触发），此时回填失效、旧回执又
    # 能倒退。改为流式遍历全部 SUCCEEDED 行，命中即返回——表规模有限，
    # 且这是升级路径上的一次性查询。
    candidates = NodeStorageDataRootChange.objects.filter(
        node_id=config.node_id,
        status=NodeStorageDataRootChange.Status.SUCCEEDED,
    ).order_by("-submitted_at").values_list("target_root", "submitted_at").iterator()
    for target_root, submitted_at in candidates:
        if _same_path(target_root, applied_root, platform=platform):
            return submitted_at
    return None


def _trim_trailing_separators(value: str, *, platform: str) -> str:
    """去掉路径尾部分隔符，但**不删 POSIX 的合法字符**。

    ``rstrip("/\\\\")`` 在 POSIX 上是错的：``/data/back\\`` 的尾部反斜杠是
    文件名的一部分，删掉就把目标改写成了另一个目录。
    """
    text = str(value or "")
    if platform == "windows":
        return text.rstrip("/\\")
    if platform and platform != "windows":
        return text.rstrip("/")
    # 平台未知：只在两种分隔符都明显是分隔符时才删，保守起见仅去 `/`。
    return text.rstrip("/")


def _is_absolute_mount_point(text: str) -> bool:
    """判断挂载点是否为绝对路径——**允许卷根与共享根**。

    与 ``_is_absolute_data_root`` 的区别：挂载点本身就是被挂载的卷/共享
    （``D:\\``、``\\\\server\\share``、``/mnt/data``），不是"卷下的子目录"。
    用数据根规则校验会把清单里合法的盘符卷根全部拒掉。
    """
    raw = str(text or "").strip()
    if not raw:
        return False
    if raw.startswith("\\\\"):
        parts = [item for item in raw.split("\\") if item]
        return len(parts) >= 2
    if raw.startswith("/"):
        return True
    if _WINDOWS_ABS_RE.match(raw):
        return True
    return False


def _is_absolute_data_root(text: str) -> bool:
    """判断数据根是否为**可用的**绝对路径。

    接受 POSIX ``/x``（含 ``/mnt`` 这类一级目录）、Windows ``C:\\x`` /
    ``C:/x``、UNC 子目录 ``\\\\server\\share\\dir``。

    拒绝：空、相对路径、文件系统根（``/``）、Windows 卷根（``C:``、``C:\\``、
    ``C:/``）、UNC 共享根本身（``\\\\server\\share``）——这些都指向"整个卷"
    或"整个共享"，把数据根设到那里会让迁移/回收操作作用于整块盘。
    """
    raw = str(text or "").strip()
    if not raw:
        return False
    # 设备命名空间（``\\?\`` 与 ``\\.\``）指向设备对象而非文件系统路径。
    if raw.startswith("\\\\?\\") or raw.startswith("\\\\.\\"):
        return False
    if raw.startswith("\\\\"):
        # UNC 至少要有 server + share + 一个子目录段；混合分隔符按 Windows
        # 语义归一再数，避免 ``\\server/share`` 被当成 3 段。
        parts = [
            item for item in raw.replace("/", "\\").split("\\")
            if item and item != "."
        ]
        return len(parts) >= 3
    if raw.startswith("/"):
        return raw.strip("/") != ""
    match = _WINDOWS_ABS_RE.match(raw)
    if not match:
        return False
    tail = raw[2:].strip("\\/")
    return tail != ""

# 操作名 → tier，与节点侧 contracts 保持一致；两侧不一致时此处直接拒绝。
OPERATION_TIERS: dict[str, str] = {
    "inventory": "a_read",
    "health": "a_read",
    "mount_device": "b_reversible",
    "unmount_device": "b_reversible",
    "connect_smb": "b_reversible",
    "connect_nfs": "b_reversible",
    "connect_iscsi": "b_reversible",
    "disconnect_network_mount": "b_reversible",
    "create_partition": "c_destructive",
    "delete_partition": "c_destructive",
    "format_device": "c_destructive",
    "create_raid": "c_destructive",
    "destroy_raid": "c_destructive",
    "create_zpool": "c_destructive",
    "destroy_zpool": "c_destructive",
}

HEALTH_STATUSES = frozenset({"passed", "warning", "failed", "unknown"})
#: 必须有可解析单盘目标的破坏性操作；缺目标时预览应显式阻塞。
DESTRUCTIVE_DEVICE_OPERATIONS = frozenset({
    "create_partition", "delete_partition", "format_device",
})
#: 以单块设备为执行目标的全部操作。缺目标时预览必须显式阻塞——B 档的
#: 挂载同样不能拿一个解析不到的指纹交给节点执行。
#:
#: ``unmount_device`` 不在其中：节点侧只按 ``mount_point`` 执行，合法的
#: "只给挂载点卸载"（设备已被拔掉但仍需卸载残留挂载）不应被设备指纹挡住。
DEVICE_TARGET_OPERATIONS = frozenset({
    *DESTRUCTIVE_DEVICE_OPERATIONS,
    "mount_device",
})
#: 只按挂载点执行的 B 档操作；预览改为校验挂载点存在。
MOUNT_POINT_OPERATIONS = frozenset({"unmount_device", "disconnect_network_mount"})
#: 销毁类阵列操作 → 允许匹配的阵列后端类型。同名阵列可能同时存在于
#: 不同后端（mdadm 与 zfs 都叫 data），预览必须按后端区分，否则会把另一个
#: 后端的成员算进影响面。``destroy_raid`` 也覆盖 macOS AppleRAID 与 Windows
#: Storage Spaces——它们的销毁都由同一个 ``destroy_raid`` 操作承载。
_RAID_DESTROY_KINDS: dict[str, frozenset[str]] = {
    "destroy_raid": frozenset({"mdadm", "appleraid", "storage_spaces"}),
    "destroy_zpool": frozenset({"zfs"}),
}
#: 创建类阵列操作 → 允许被纳入"受影响设备"预览的阵列后端。
#: 创建只关心单盘设备，不涉及既有阵列，这里保留空集以表明语义。
_RAID_CREATE_KINDS: dict[str, frozenset[str]] = {
    "create_raid": frozenset({"mdadm", "appleraid", "storage_spaces"}),
    "create_zpool": frozenset({"zfs"}),
}


class StorageError(Exception):
    """可安全回传前端的存储错误。"""

    def __init__(self, code: str, message: str, http_status: int = 400) -> None:
        """初始化错误码、消息与 HTTP 状态码。"""
        super().__init__(message)
        self.code = code
        self.message = message
        self.http_status = http_status


@dataclass(frozen=True)
class StorageOperationRequest:
    """一次操作提交请求，字段在 API 层已做过类型校验。"""

    operation: str
    target_fingerprint: str
    payload: dict[str, object]
    idempotency_key: str
    confirmation: str = ""

    @property
    def tier(self) -> str:
        """返回操作对应的风险档；未登记的操作抛 StorageError。"""
        return operation_tier(self.operation)


def operation_tier(operation: str) -> str:
    """返回操作的风险档；未登记的操作直接拒绝而不是默认放行。"""
    tier = OPERATION_TIERS.get(operation)
    if tier is None:
        raise StorageError("INVALID_OPERATION", f"不支持的操作: {operation}")
    return tier


def _validate_idempotency_key(value: str) -> str:
    """校验幂等键格式并返回去空白后的值。

    Args:
        value: 原始幂等键。

    Returns:
        合法且去空白后的幂等键。

    Raises:
        StorageError: 幂等键不符合 1-96 位字母数字或 ``_.:-`` 字符集。
    """
    text = str(value or "").strip()
    if not _IDEMPOTENCY_RE.fullmatch(text):
        raise StorageError("IDEMPOTENCY_KEY_INVALID", "幂等键必须为 1-96 位字母数字或 _.:-")
    return text


def _online_node(node: Node) -> Node:
    """确认节点在线且协议支持存储能力。"""
    current = Node.objects.filter(uuid=node.uuid).first()
    if current is None:
        raise StorageError("NODE_NOT_FOUND", "节点不存在", 404)
    if not Node_BaseInfo.objects.filter(node=current, online=True).exists():
        raise StorageError("NODE_OFFLINE", "节点当前离线", 409)
    if int(current.protocol_version or 0) < REQUIRED_PROTOCOL_VERSION:
        raise StorageError("NODE_PROTOCOL_UNSUPPORTED", "节点 Agent 不支持存储管理协议，请先升级", 409)
    return current


def _raise_for_rpc_error(exc: GatewayRpcError) -> None:
    """把网关 RPC 错误映射为面向前端的 StorageError。

    Args:
        exc: 网关 RPC 抛出的错误。

    Raises:
        StorageError: 节点背压限流、节点离线或其他派发拒绝。
    """
    if exc.code == "NODE_BACKPRESSURE_LIMIT_EXCEEDED":
        raise StorageError("NODE_BACKPRESSURE", "节点命令请求繁忙，请稍后重试", 429) from exc
    if exc.code == "NODE_OFFLINE":
        raise StorageError("NODE_OFFLINE", "节点当前离线", 409) from exc
    raise StorageError("DISPATCH_REJECTED", f"节点命令被拒绝: {exc.message or exc.code}", 502) from exc


def _safe_flags(node: Node) -> dict[str, object]:
    """读取节点安全开关；缺失一律按关闭处理。"""
    return node.safe_flags if isinstance(node.safe_flags, dict) else {}


def require_switch(node: Node, *, destructive: bool) -> None:
    """校验节点侧开关；这是四重门控中的节点侧一道。"""
    flags = _safe_flags(node)
    if not bool(flags.get("storage_manage", False)):
        raise StorageError("STORAGE_MANAGE_DISABLED", "目标节点未启用存储管理能力", 403)
    if destructive and not bool(flags.get("storage_destructive", False)):
        raise StorageError("STORAGE_DESTRUCTIVE_DISABLED", "目标节点未启用破坏性磁盘操作", 403)


def require_global_switch(*, destructive: bool) -> None:
    """校验全局设置开关；这是四重门控中的全局侧一道。

    全局关闭时任何节点都无法执行，避免运维只想关全局却被单节点开关绕过。
    """
    from src.apps.node_manager.services.storage_settings import disk_management_flags

    flags = disk_management_flags()
    if not flags["enable_mutation"]:
        raise StorageError("STORAGE_MUTATION_DISABLED", "系统未启用磁盘写操作", 403)
    if destructive and not flags["enable_destructive"]:
        raise StorageError("STORAGE_DESTRUCTIVE_DISABLED", "系统未启用破坏性磁盘操作", 403)


# --------------------------------------------------------------------- 采集


def request_storage_inventory(*, node: Node, actor, request, idempotency_key: str) -> str:
    """下发一次存储采集请求并返回请求号。

    幂等键由 ``uuid5`` 派生成稳定 request_id，节点上报时按
    ``(node, request_id)`` 唯一约束去重，因此重复点击不会产生多份快照。
    """
    key = _validate_idempotency_key(idempotency_key)
    current = _online_node(node)
    if not bool(_safe_flags(current).get("storage_inventory", True)):
        raise StorageError("STORAGE_INVENTORY_DISABLED", "目标节点未启用磁盘信息采集", 403)
    request_id = str(uuid.uuid5(
        uuid.NAMESPACE_URL,
        f"node-storage-inventory:{current.uuid}:{actor.pk}:{key}",
    ))
    from src.apps.core.audit.publisher import default_audit_publisher

    try:
        res = default_storage_rpc.collect_inventory(
            str(current.uuid),
            request_id=request_id,
            actor_user_id=getattr(actor, "pk", None),
        )
    except GatewayRpcError as exc:
        _raise_for_rpc_error(exc)
    if not isinstance(res, dict) or not res.get("ok"):
        raw_code = str(res.get("error_code") or "").strip() if isinstance(res, dict) else ""
        error_code = raw_code.upper() if raw_code else "STORAGE_INVENTORY_FAILED"
        message = (
            str(res.get("message") or res.get("error") or "").strip()
            if isinstance(res, dict)
            else ""
        ) or "节点磁盘信息采集失败"
        http_status = 403 if raw_code.lower() in {"permission_denied", "storage_inventory_disabled"} else 502
        raise StorageError(error_code, message, http_status)
    persisted = handle_storage_inventory_result(str(current.uuid), res)
    if not persisted:
        raise StorageError("STORAGE_INVENTORY_INVALID", "节点返回的磁盘信息格式无效", 502)
    default_audit_publisher.write(
        action_id="node_manager.storage_collected",
        actor=actor,
        request=request,
        node=current,
        target_type="node_storage_collection",
        target_id=request_id,
        related_node_uuid=str(current.uuid),
        content="下发节点磁盘信息采集",
        payload={"request_id": request_id},
        idempotency_key=f"node-storage-inventory:{current.uuid}:{request_id}:requested",
    )
    return request_id


def _bounded_int(value: object, *, minimum: int, maximum: int) -> int | None:
    """把上报数值规约为有界整数；非数字返回 None 而不是 0。"""
    if value is None or isinstance(value, bool):
        return None
    try:
        number = int(value)
    except (TypeError, ValueError):
        return None
    return min(max(number, minimum), maximum)


def _normalize_device(raw: object) -> dict[str, object] | None:
    """闭集校验单个设备记录；未知字段丢弃，关键字段缺失则整条拒绝。"""
    if not isinstance(raw, dict):
        return None
    fingerprint = str(raw.get("fingerprint") or "").strip()
    device_path = str(raw.get("device_path") or "").strip()
    if not fingerprint or len(fingerprint) > 128 or not device_path or len(device_path) > 128:
        return None
    partitions: list[dict[str, object]] = []
    for part in raw.get("partitions") or []:
        if not isinstance(part, dict) or len(partitions) >= MAX_PARTITIONS_PER_DEVICE:
            continue
        partitions.append({
            "name": str(part.get("name") or "")[:128],
            "size_bytes": _bounded_int(part.get("size_bytes"), minimum=0, maximum=2**60),
            "fstype": str(part.get("fstype") or "")[:64],
            "mount_point": str(part.get("mount_point") or "")[:512],
            "partition_type": str(part.get("partition_type") or "")[:32],
            "used_bytes": _bounded_int(part.get("used_bytes"), minimum=0, maximum=2**60),
            "free_bytes": _bounded_int(part.get("free_bytes"), minimum=0, maximum=2**60),
        })
    return {
        "fingerprint": fingerprint[:128],
        "device_path": device_path[:128],
        "model": str(raw.get("model") or "")[:128],
        "serial": str(raw.get("serial") or "")[:128],
        "wwn": str(raw.get("wwn") or "")[:128],
        "size_bytes": _bounded_int(raw.get("size_bytes"), minimum=0, maximum=2**60),
        "used_bytes": _bounded_int(raw.get("used_bytes"), minimum=0, maximum=2**60),
        "free_bytes": _bounded_int(raw.get("free_bytes"), minimum=0, maximum=2**60),
        "rotational": raw.get("rotational") if isinstance(raw.get("rotational"), bool) else None,
        "transport": str(raw.get("transport") or "")[:32],
        "device_type": str(raw.get("device_type") or "")[:32],
        "fstype": str(raw.get("fstype") or "")[:64],
        "mount_point": str(raw.get("mount_point") or "")[:512],
        "parent": str(raw.get("parent") or "")[:128],
        "partitions": partitions,
        "writable": bool(raw.get("writable")),
    }


def _normalize_report(data: object) -> tuple[dict[str, object] | None, str]:
    """校验节点上报的采集结果；任何致命结构问题整份丢弃。"""
    if not isinstance(data, dict):
        return None, "result 不是对象"
    devices_raw = data.get("devices")
    if not isinstance(devices_raw, list):
        return None, "devices 不是数组"
    if len(devices_raw) > MAX_DEVICES:
        return None, f"devices 超过 {MAX_DEVICES} 条"
    devices = [item for item in (_normalize_device(raw) for raw in devices_raw) if item is not None]
    mounts: list[dict[str, object]] = []
    for entry in data.get("mounts") or []:
        if not isinstance(entry, dict):
            continue
        mounts.append({
            "device": str(entry.get("device") or "")[:256],
            "mount_point": str(entry.get("mount_point") or "")[:512],
            "fstype": str(entry.get("fstype") or "")[:64],
            "options": str(entry.get("options") or "")[:256],
            "size_bytes": _bounded_int(entry.get("size_bytes"), minimum=0, maximum=2**60),
            "free_bytes": _bounded_int(entry.get("free_bytes"), minimum=0, maximum=2**60),
        })
    network_mounts: list[dict[str, object]] = []
    for entry in data.get("network_mounts") or []:
        if not isinstance(entry, dict):
            continue
        network_mounts.append({
            "kind": str(entry.get("kind") or "")[:16],
            "source": str(entry.get("source") or "")[:512],
            "mount_point": str(entry.get("mount_point") or "")[:512],
            "options": str(entry.get("options") or "")[:256],
        })
    raids: list[dict[str, object]] = []
    for entry in data.get("raids") or []:
        if not isinstance(entry, dict):
            continue
        raids.append({
            "kind": str(entry.get("kind") or "")[:32],
            "name": str(entry.get("name") or "")[:128],
            # 稳定标识（Storage Spaces UniqueId、AppleRAID UUID）。销毁必须按它
            # 定位：友好名允许重名且可被改名，按名字会命中错的对象。
            "unique_id": str(entry.get("unique_id") or "")[:128],
            "detail": str(entry.get("detail") or "")[:512],
            "size_bytes": _bounded_int(entry.get("size_bytes"), minimum=0, maximum=2**60),
            "allocated_bytes": _bounded_int(entry.get("allocated_bytes"), minimum=0, maximum=2**60),
            "state": str(entry.get("state") or "")[:32],
            # 成员必须保留：预览要靠它展示"哪些盘会受影响"，
            # 归一化时丢掉会让审批人看到空的影响面。
            "members": [
                str(item)[:128] for item in (entry.get("members") or [])
                if isinstance(item, str)
            ][:64],
        })
    warnings = [str(item)[:256] for item in (data.get("warnings") or []) if isinstance(item, str)][:32]
    active_workloads = [
        str(item)[:128] for item in (data.get("active_workloads") or []) if isinstance(item, str)
    ][:64]
    return {
        "devices": devices,
        "mounts": mounts,
        "network_mounts": network_mounts,
        "raids": raids,
        "warnings": warnings,
        "active_workloads": active_workloads,
        "health_samples": _normalize_health_samples(data.get("health_samples")),
    }, ""


def _normalize_health_samples(raw: object) -> list[dict[str, object]]:
    """校验健康样本。"""
    if not isinstance(raw, list):
        return []
    samples: list[dict[str, object]] = []
    for entry in raw[:MAX_DEVICES]:
        if not isinstance(entry, dict):
            continue
        status = str(entry.get("status") or "unknown")
        if status not in HEALTH_STATUSES:
            status = "unknown"
        samples.append({
            "device_fingerprint": str(entry.get("device_fingerprint") or "")[:128],
            "device_path": str(entry.get("device_path") or "")[:128],
            "status": status,
            "temperature_c": _bounded_int(entry.get("temperature_c"), minimum=-40, maximum=200),
            "power_on_hours": _bounded_int(entry.get("power_on_hours"), minimum=0, maximum=2**40),
            "wear_level_percent": _bounded_int(entry.get("wear_level_percent"), minimum=0, maximum=100),
            "reallocated_sectors": _bounded_int(entry.get("reallocated_sectors"), minimum=0, maximum=2**40),
        })
    return samples


def handle_storage_inventory_result(node_uuid: str, data: dict) -> bool:
    """持久化节点上报的存储采集结果，并按内容去重。

    Returns:
        bool: 成功持久化（或同 request_id 幂等已存在）返回 True，校验失败或无效返回 False。
    """
    if not isinstance(data, dict) or not data.get("ok"):
        return False
    body = data.get("data")
    if not isinstance(body, dict):
        return False
    inner = body.get("data") if isinstance(body.get("data"), dict) else body
    try:
        request_id = uuid.UUID(
            str(inner.get("request_id") or body.get("request_id") or data.get("request_id") or "")
        )
    except (TypeError, ValueError, AttributeError):
        return False
    report, reject_reason = _normalize_report(inner.get("data") if isinstance(inner.get("data"), dict) else inner)
    if report is None:
        Log.warning(f"节点 {node_uuid} 上报的存储报告校验失败，已丢弃: {reject_reason}")
        return False
    encoded = json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    if len(encoded) > MAX_REPORT_BYTES:
        Log.warning(f"节点 {node_uuid} 上报的存储报告超过体积上限，已丢弃")
        return False
    digest = hashlib.sha256(encoded.encode()).hexdigest()
    platform_name = str(inner.get("platform") or body.get("platform") or data.get("platform") or "")[:16]
    if "elevated" in inner:
        elevated = bool(inner.get("elevated"))
    elif "elevated" in body:
        elevated = bool(body.get("elevated"))
    else:
        elevated = bool(data.get("elevated", False))

    def _persist() -> None:
        """在事务内落库快照与健康样本，并按 request_id 去重。"""
        with transaction.atomic():
            if NodeStorageInventory.objects.select_for_update().filter(node_id=node_uuid, request_id=request_id).exists():
                return
            snapshot = NodeStorageInventory.objects.create(
                node_id=node_uuid,
                request_id=request_id,
                content_sha256=digest,
                platform=platform_name,
                elevated=elevated,
                devices=report["devices"],
                raids=report["raids"],
                network_mounts=report["network_mounts"],
                warnings=report["warnings"],
                active_workloads=report["active_workloads"],
            )
            NodeStorageInventory.objects.filter(node_id=node_uuid, is_current=True).exclude(
                snapshot_id=snapshot.snapshot_id,
            ).update(is_current=False)
            now = timezone.now()
            samples = [sample for sample in report["health_samples"] if sample.get("device_fingerprint")]
            if samples:
                NodeStorageHealth.objects.bulk_create([
                    NodeStorageHealth(
                        node_id=node_uuid,
                        device_fingerprint=sample["device_fingerprint"],
                        status=sample["status"],
                        temperature_c=sample["temperature_c"],
                        power_on_hours=sample["power_on_hours"],
                        wear_level_percent=sample["wear_level_percent"],
                        reallocated_sectors=sample["reallocated_sectors"],
                        collected_at=now,
                    )
                    for sample in samples
                ])
            _trim_snapshots(node_uuid)

    _persist()
    # 趋势写入必须在事务提交之后：TDengine 是外部 IO，且降级时还要写主库。
    samples_for_tdengine = [
        sample for sample in report["health_samples"] if sample.get("device_fingerprint")
    ]
    if samples_for_tdengine:
        transaction.on_commit(
            lambda: _enqueue_disk_health_trend(node_uuid, samples_for_tdengine),
            robust=True,
        )
    # 新快照带来新的挂载占用：顺带刷新预留的已用量，避免界面长期显示 0。
    transaction.on_commit(
        lambda: _refresh_reservations_safely(node_uuid),
        robust=True,
    )
    return True


def _refresh_reservations_safely(node_uuid: str) -> None:
    """刷新预留用量；失败只记日志，不影响快照落库结果。"""
    node = Node.objects.filter(uuid=node_uuid).first()
    if node is None:
        return
    try:
        refresh_reservation_usage(node)
    except Exception as exc:  # noqa: BLE001 - 预留刷新是附属动作
        Log.warning(f"刷新存储预留用量失败 node_uuid={node_uuid}: {type(exc).__name__}: {exc}")


def _enqueue_disk_health_trend(node_uuid: str, samples: list[dict[str, object]]) -> None:
    """把磁盘健康样本投递给 worker 写入时序库，避免请求线程做外部 IO。"""
    from src.apps.workers.task_queue import TaskQueue

    try:
        TaskQueue.enqueue(
            queue="default",
            task_type="node.storage.persist_disk_health",
            payload={
                "node_uuid": node_uuid,
                "samples": [
                    {
                        "device_fingerprint": sample.get("device_fingerprint"),
                        "temperature_c": sample.get("temperature_c"),
                        "wear_level_percent": sample.get("wear_level_percent"),
                        "power_on_hours": sample.get("power_on_hours"),
                        "reallocated_sectors": sample.get("reallocated_sectors"),
                        "status_code": _STATUS_CODES.get(str(sample.get("status") or "unknown"), 0),
                    }
                    for sample in samples[:MAX_DEVICES]
                ],
            },
            idempotency_key=f"disk-health:{node_uuid}:{uuid.uuid4().hex[:12]}",
        )
    except Exception as exc:  # noqa: BLE001 - 趋势写入失败不能影响快照落库
        Log.warning(f"磁盘健康趋势入队失败 node_uuid={node_uuid}: {type(exc).__name__}: {exc}")


# 健康状态码：时序库只存整数，查询侧再映射回文案。
_STATUS_CODES = {"unknown": 0, "passed": 1, "warning": 2, "failed": 3}


def _trim_snapshots(node_uuid: str) -> None:
    """只保留最新若干份快照，避免历史无限增长。"""
    stale = list(
        NodeStorageInventory.objects.filter(node_id=node_uuid)
        .order_by("-collected_at")
        .values_list("snapshot_id", flat=True)[SNAPSHOT_KEEP:]
    )
    if stale:
        NodeStorageInventory.objects.filter(snapshot_id__in=stale).delete()


def latest_inventory(node: Node) -> dict[str, object] | None:
    """返回节点最新一份存储快照；没有则返回 None。"""
    snapshot = (
        NodeStorageInventory.objects.filter(node=node, is_current=True)
        .order_by("-collected_at")
        .first()
    )
    if snapshot is None:
        return None
    return {
        "snapshot_id": str(snapshot.snapshot_id),
        "collected_at": snapshot.collected_at,
        "platform": snapshot.platform,
        "elevated": snapshot.elevated,
        "devices": snapshot.devices,
        "raids": snapshot.raids,
        "network_mounts": snapshot.network_mounts,
        "warnings": snapshot.warnings,
    }


def health_samples(node: Node, *, device_fingerprint: str = "", limit: int = 200) -> list[dict[str, object]]:
    """返回健康采样；可按设备过滤用于趋势图。"""
    query = NodeStorageHealth.objects.filter(node=node)
    if device_fingerprint:
        query = query.filter(device_fingerprint=device_fingerprint)
    capped = min(max(limit, 1), 1000)
    rows = query.order_by("-collected_at")[:capped]
    return [
        {
            "device_fingerprint": row.device_fingerprint,
            "status": row.status,
            "temperature_c": row.temperature_c,
            "power_on_hours": row.power_on_hours,
            "wear_level_percent": row.wear_level_percent,
            "reallocated_sectors": row.reallocated_sectors,
            "collected_at": row.collected_at,
        }
        for row in rows
    ]


# --------------------------------------------------------------------- 操作


def operation_to_dict(item: NodeStorageOperation) -> dict[str, object]:
    """把操作行序列化为稳定结构。"""
    return {
        "operation_id": str(item.operation_id),
        "node_uuid": str(item.node_id),
        "tier": item.tier,
        "operation": item.operation,
        "target_fingerprint": item.target_fingerprint,
        "status": item.status,
        "preview": item.preview,
        "result": item.result,
        "risk_connection": item.risk_connection,
        "approval_request_id": str(item.approval_request_id or ""),
        "error_code": item.error_code,
        "error_message": item.error_message,
        "submitted_at": item.submitted_at,
        "sent_at": item.sent_at,
        "completed_at": item.completed_at,
    }


def build_preview(node: Node, spec: StorageOperationRequest) -> dict[str, object]:
    """根据最新快照生成操作影响面，供前端确认。

    预览只读、不修改任何状态；设备匹配失败时明确说明，而不是给一个空预览。
    """
    # 预览与节点必须用**同一个**目标判据：节点侧解析的是
    # ``payload.device_fingerprint``，若预览只看顶层 target_fingerprint，
    # 两者可能指向不同设备（"预览 A 盘、执行 B 盘"）。
    effective_target = str(spec.payload.get("device_fingerprint") or spec.target_fingerprint or "")
    if spec.payload.get("device_fingerprint") and spec.target_fingerprint and (
        str(spec.payload["device_fingerprint"]) != spec.target_fingerprint
    ):
        raise StorageError(
            "TARGET_MISMATCH",
            "请求中的目标设备与执行目标不一致",
            409,
        )
    inventory = latest_inventory(node)
    devices = (inventory or {}).get("devices") or []
    target = next(
        (device for device in devices if str(device.get("fingerprint")) == effective_target),
        None,
    )
    preview: dict[str, object] = {
        "operation": spec.operation,
        "tier": spec.tier,
        "target_fingerprint": effective_target,
        "device_found": target is not None,
        "device": target,
        "confirmation_required": spec.tier == "c_destructive",
    }
    if target is not None:
        partitions = target.get("partitions") or []
        preview["affected_partitions"] = partitions
        preview["data_at_risk_bytes"] = sum(
            int(part.get("size_bytes") or 0) for part in partitions if isinstance(part, dict)
        )
    elif spec.operation in DEVICE_TARGET_OPERATIONS:
        # 任何以单块设备为目标的操作用不上"看起来没影响"的空预览：B 档的
        # 挂载/卸载同样会把错误的目标交给节点去执行。
        preview["blocking_reason"] = "target_not_found"
    # 阵列操作：只展示**与本次操作相关**的阵列与成员，不能把所有阵列的成员
    # 合在一起——那会让审批人看到一堆与本次无关的设备。销毁类操作还必须按
    # 后端类型过滤：mdadm 与 zfs 可以有同名对象（例如都叫 data），不区分类型
    # 会把另一个后端的成员也算进"将受影响"。
    if spec.operation in _RAID_DESTROY_KINDS:
        raid_name = str(spec.payload.get("name") or "")
        # 前端会带上 resolved_unique_id（阵列稳定标识）。它比名字可靠：名字
        # 允许重名且可被改名。有稳定 ID 时优先用它匹配，否则退回名字。
        stable_id = str(spec.payload.get("resolved_unique_id") or "")
        allowed_kinds = _RAID_DESTROY_KINDS[spec.operation]
        # 匹配优先级：稳定 ID > 阵列名。转成唯一 ID 后按名字匹配会命中同名
        # 的另一个池——Windows 允许两个存储池同名，销毁会打错对象。
        related = [
            raid for raid in ((inventory or {}).get("raids") or [])
            if isinstance(raid, dict)
            and str(raid.get("kind") or "") in allowed_kinds
            and (
                # 有稳定 ID 时**只用它**匹配：再叠加"名字等于某阵列 unique_id"
                # 会让一个失效的 ID 改绑到另一项（stable=gone 时误选 B）。
                (str(raid.get("unique_id") or "") == stable_id if stable_id
                 else str(raid.get("name") or "") == raid_name)
            )
        ]
        # 无稳定 ID 且名字命中多个同名阵列：无法确定影响面，必须显式阻塞。
        if len(related) > 1 and not stable_id:
            preview["blocking_reason"] = "target_ambiguous"
            preview["existing_raids"] = related
            preview["affected_raid_members"] = []
            return preview
        # 有稳定 ID 时 related 只含同 ID 的项：多命中说明清单里有重复的
        # 稳定标识（数据异常），不能任选一个执行。
        if len(related) > 1:
            preview["blocking_reason"] = "target_ambiguous"
            preview["existing_raids"] = related
            preview["affected_raid_members"] = []
            return preview
        preview["existing_raids"] = related
        preview["affected_raid_members"] = sorted({
            str(member)
            for raid in related
            for member in (raid.get("members") or [])
            if isinstance(member, str)
        })
        if not related:
            # 名字对不上任何阵列时必须显式标记，否则审批人看到的是"无成员"
            # 的空影响面，容易被误读成"没有东西会被破坏"。
            preview["blocking_reason"] = "target_not_found"
    elif spec.operation in {"create_raid", "create_zpool"}:
        targets = {
            str(item) for item in (spec.payload.get("device_fingerprints") or [])
            if isinstance(item, str)
        }
        devices = (inventory or {}).get("devices") or []
        affected = [
            {"fingerprint": str(d.get("fingerprint") or ""), "device_path": str(d.get("device_path") or "")}
            for d in devices
            if isinstance(d, dict) and str(d.get("fingerprint") or "") in targets
        ]
        preview["affected_devices"] = affected
        preview["existing_raids"] = []
        # 创建的影响面必须非空且覆盖全部声明设备：只命中一部分说明有设备
        # 解析不到，按这些指纹建阵列会失败或误伤。
        if not targets:
            preview["blocking_reason"] = "target_not_found"
        elif len(affected) != len(targets):
            missing = sorted(targets - {item["fingerprint"] for item in affected})
            preview["blocking_reason"] = "target_not_found"
            preview["missing_device_fingerprints"] = missing[:16]
    return preview


def submit_storage_operation(
    *,
    node: Node,
    actor,
    request,
    spec: StorageOperationRequest,
    risk_approved: bool = False,
) -> NodeStorageOperation:
    """提交一次存储操作。

    破坏性操作要求调用方显式传来 ``risk_approved=True``（由审批回调设置）；
    审批创建与状态流转由 ``services/storage_approval.py`` 负责，此处只做
    门控、幂等与下发。
    """
    key = _validate_idempotency_key(spec.idempotency_key)
    tier = spec.tier
    destructive = tier == "c_destructive"
    current = _online_node(node)
    require_switch(current, destructive=destructive)
    if destructive:
        if not risk_approved:
            raise StorageError("APPROVAL_REQUIRED", "破坏性磁盘操作需要审批确认", 409)
        if spec.confirmation != spec.target_fingerprint[-6:]:
            raise StorageError("CONFIRMATION_MISMATCH", "设备指纹确认码不匹配")
    existing = NodeStorageOperation.objects.filter(
        node=current, requested_by=actor, idempotency_key=key,
    ).first()
    if existing is not None:
        return existing
    preview = build_preview(current, spec)
    # 预览明确说"目标解析不到"时不得落库下发：预览是审批人看到的影响面，
    # 它已经报告无目标，节点侧却可能解析到磁盘上另一个设备。
    if preview.get("blocking_reason") == "target_not_found":
        raise StorageError(
            "TARGET_NOT_FOUND",
            "目标不在最新磁盘清单中（或名称对不上任何阵列），请先刷新清单后重试",
            409,
        )
    try:
        with transaction.atomic():
            item = NodeStorageOperation.objects.create(
                node=current,
                requested_by=actor,
                idempotency_key=key,
                tier=tier,
                operation=spec.operation,
                target_fingerprint=spec.target_fingerprint,
                request_payload=spec.payload,
                preview=preview,
                risk_connection=destructive,
                status=NodeStorageOperation.Status.PENDING,
                deadline_at=timezone.now() + OPERATION_TIMEOUT,
            )
    except IntegrityError as exc:
        # 单节点互斥：同一节点只允许一个活动操作，冲突返回可行动的错误。
        raise StorageError("OPERATION_CONFLICT", "该节点已有进行中的磁盘操作，请等待完成", 409) from exc
    _dispatch_operation(item, actor, request)
    return item


def _dispatch_operation(item: NodeStorageOperation, actor, request) -> None:
    """实际下发到节点；失败时把操作标记为 failed 而不是留在 pending。"""
    op_payload = dict(item.request_payload)
    if item.tier == "c_destructive":
        op_payload["confirmation"] = str(item.request_payload.get("confirmation") or "")

    def _on_commit() -> None:
        """事务提交后把操作下发到节点，失败时落 failed 状态。"""
        try:
            res = default_storage_rpc.execute_operation(
                str(item.node_id),
                request_id=str(item.operation_id),
                operation=item.operation,
                tier=item.tier,
                payload=op_payload,
                actor_user_id=getattr(actor, "pk", None),
            )
        except Exception as exc:  # noqa: BLE001 - 下发失败必须落状态而不是抛给调用方
            Log.error(f"存储操作下发失败 operation_id={item.operation_id}: {exc}")
            NodeStorageOperation.objects.filter(
                operation_id=item.operation_id,
                status__in=NodeStorageOperation.ACTIVE_STATUSES,
            ).update(
                status=NodeStorageOperation.Status.FAILED,
                error_code="DISPATCH_FAILED",
                error_message=str(exc)[:1024],
                completed_at=timezone.now(),
            )
            return
        NodeStorageOperation.objects.filter(
            operation_id=item.operation_id,
            status=NodeStorageOperation.Status.PENDING,
        ).update(status=NodeStorageOperation.Status.SENT, sent_at=timezone.now())
        handle_storage_operation_result(str(item.node_id), res)

    transaction.on_commit(_on_commit, robust=True)


def audit_storage_operation(*, item: NodeStorageOperation, actor, request, event: str) -> None:
    """写存储操作审计；每种事件用稳定幂等键，重复投递不产生重复记录。"""
    from src.apps.core.audit.publisher import default_audit_publisher

    try:
        default_audit_publisher.write(
            action_id="node_manager.storage_operation",
            actor=actor,
            request=request,
            node=item.node,
            target_type="node_storage_operation",
            target_id=str(item.operation_id),
            related_node_uuid=str(item.node_id),
            content=f"磁盘操作 {item.operation} {event}",
            # 只记录闭集操作名、风险档与目标指纹，不写节点原始输出。
            payload={
                "tier": item.tier,
                "operation": item.operation,
                "target_fingerprint": item.target_fingerprint,
                "status": item.status,
                "error_code": item.error_code,
            },
            idempotency_key=f"node-storage-op:{item.operation_id}:{event}",
        )
    except Exception as exc:  # noqa: BLE001 - 审计失败不阻断主流程但必须留痕
        Log.warning(f"存储操作审计写入失败 operation_id={item.operation_id}: {exc}")


def handle_storage_operation_result(node_uuid: str, data: dict) -> None:
    """处理节点上报的操作结果，推进状态机并按需审计。"""
    try:
        operation_id = uuid.UUID(str(data.get("request_id") or ""))
    except (TypeError, ValueError, AttributeError):
        return
    ok = bool(data.get("ok"))
    with transaction.atomic():
        item = NodeStorageOperation.objects.select_for_update().filter(
            operation_id=operation_id, node_id=node_uuid,
        ).first()
        if item is None:
            return
        if item.status in {
            NodeStorageOperation.Status.SUCCEEDED,
            NodeStorageOperation.Status.FAILED,
            NodeStorageOperation.Status.TIMEOUT,
            NodeStorageOperation.Status.CANCELLED,
            NodeStorageOperation.Status.ROLLED_BACK,
        }:
            return
        item.status = NodeStorageOperation.Status.SUCCEEDED if ok else NodeStorageOperation.Status.FAILED
        item.result = _safe_result(data.get("data") if isinstance(data.get("data"), dict) else {})
        item.error_code = "" if ok else str(data.get("error_code") or "")[:64]
        item.error_message = "" if ok else str(data.get("message") or "")[:1024]
        item.completed_at = timezone.now()
        item.save(update_fields=["status", "result", "error_code", "error_message", "completed_at"])
    if item.requested_by_id:
        transaction.on_commit(
            lambda: audit_storage_operation(
                item=item, actor=item.requested_by, request=None,
                event="succeeded" if ok else "failed",
            ),
            robust=True,
        )


def _safe_result(data: dict[str, object]) -> dict[str, object]:
    """结果只保留受控字段，避免把节点原始输出原样落库。"""
    allowed = {
        "ok", "platform", "tier", "operation", "data", "before", "after",
        "message", "error_code", "raw_error_summary", "duration_ms",
    }
    return {key: value for key, value in data.items() if key in allowed}


def cancel_storage_operation(*, node: Node, operation_id: str, actor) -> NodeStorageOperation:
    """取消一个尚未完成的存储操作。

    已经下发到节点的操作无法撤回（节点可能已在执行），因此只允许取消
    ``pending`` 状态；其余状态返回冲突，避免界面给出"已取消但实际执行完成"。
    """
    try:
        identifier = uuid.UUID(str(operation_id))
    except (TypeError, ValueError, AttributeError) as exc:
        raise StorageError("OPERATION_NOT_FOUND", "操作不存在", 404) from exc
    with transaction.atomic():
        item = NodeStorageOperation.objects.select_for_update().filter(
            operation_id=identifier, node=node,
        ).first()
        if item is None:
            raise StorageError("OPERATION_NOT_FOUND", "操作不存在", 404)
        if item.status != NodeStorageOperation.Status.PENDING:
            raise StorageError("OPERATION_NOT_CANCELLABLE", "操作已下发，无法取消", 409)
        item.status = NodeStorageOperation.Status.CANCELLED
        item.completed_at = timezone.now()
        item.save(update_fields=["status", "completed_at"])
    return item


# --------------------------------------------------------------------- 数据根目录


def storage_config_data(node: Node) -> dict[str, object]:
    """返回节点存储配置的当前视图。"""
    config = NodeStorageConfig.objects.filter(node=node).first()
    change = (
        NodeStorageDataRootChange.objects.filter(node=node)
        .order_by("-submitted_at")
        .first()
    )
    return {
        "node_uuid": str(node.uuid),
        "data_root": config.data_root if config else "",
        "applied_root": config.applied_root if config else "",
        "previous_root": config.previous_root if config else "",
        "migration_state": config.migration_state if config else NodeStorageConfig.MigrationState.IDLE,
        "last_result": config.last_result if config else {},
        "latest_change": {
            "change_id": str(change.change_id),
            "target_root": change.target_root,
            "status": change.status,
            "migrate_existing": change.migrate_existing,
            "result": change.result,
            "error_code": change.error_code,
            "error_message": change.error_message,
            "submitted_at": change.submitted_at,
            "completed_at": change.completed_at,
        } if change else None,
    }


def _node_storage_busy_reason(node: Node) -> str:
    """节点是否正在执行会写数据目录的操作。

    判据只看宿主自己的持久化状态（活动磁盘操作、未完成的切根），不依赖节点
    上报——节点不可达时更不该切根。
    """
    active_operation = NodeStorageOperation.objects.filter(
        node=node, status__in=NodeStorageOperation.ACTIVE_STATUSES,
    ).first()
    if active_operation is not None:
        return f"磁盘操作 {active_operation.operation}"
    active_change = NodeStorageDataRootChange.objects.filter(
        node=node, status__in=NodeStorageDataRootChange.ACTIVE_STATUSES,
    ).first()
    if active_change is not None:
        return "数据目录变更进行中"
    # 节点上仍有工作负载在跑：它们正在写工作区目录，切根会让这些写入落到旧根，
    # 迁移完成后出现"任务成功但数据不在新根"的假象。
    snapshot = (
        NodeStorageInventory.objects.filter(node=node, is_current=True)
        .order_by("-collected_at")
        .first()
    )
    if snapshot is not None and snapshot.active_workloads:
        return f"节点上有 {len(snapshot.active_workloads)} 个活动工作负载"
    return ""


def submit_data_root_change(
    *, node: Node, actor, request, data_root: str, migrate_existing: bool, idempotency_key: str,
) -> NodeStorageDataRootChange:
    """提交数据根目录切换；由节点执行并在回执中确认实际生效值。"""
    key = _validate_idempotency_key(idempotency_key)
    current = _online_node(node)
    if not bool(_safe_flags(current).get("storage_config", False)):
        raise StorageError("STORAGE_CONFIG_DISABLED", "目标节点未启用数据目录变更能力", 403)
    target = str(data_root or "").strip()
    if not _is_absolute_data_root(target) or ".." in target or len(target) > 512:
        raise StorageError("INVALID_DATA_ROOT", "数据根目录必须是 512 字符内的绝对路径")
    platform = _node_platform(current)
    normalized_target = _trim_trailing_separators(target, platform=platform)

    def _same_request(change: NodeStorageDataRootChange) -> bool:
        """同键请求是否**同参**：只比规范化目标与迁移选项。

        同键异参说明调用方换了意图却复用幂等键，不能返回旧记录（那会让
        调用方以为新意图已被接受）。
        """
        return (
            _same_path(change.target_root, normalized_target, platform=platform)
            and bool(change.migrate_existing) == bool(migrate_existing)
        )

    existing = NodeStorageDataRootChange.objects.filter(
        node=current, requested_by=actor, idempotency_key=key,
    ).first()
    if existing is not None:
        if not _same_request(existing):
            raise StorageError(
                "IDEMPOTENCY_CONFLICT",
                "同一幂等键已用于不同的目标或迁移选项，请换用新的幂等键",
                409,
            )
        return existing
    # 下面所有判定都必须在**同一行锁内**完成：同键回查、活动变更、同根短路
    # 与节点忙碌彼此依赖同一份状态。在锁外先判同根会绕过活动变更检查——
    # 节点正在 /old → /new 迁移时提交 /old 会得到"成功、无变化"，而磁盘上
    # 那次迁移仍在进行。
    NodeStorageConfig.objects.get_or_create(node=current)
    try:
        with transaction.atomic():
            # 行锁先拿：后续判定与写入都基于同一份被锁定的状态。
            config = NodeStorageConfig.objects.select_for_update().get(node=current)
            # 事务内回查同键并发：两个并发请求都可能在外层 filter 里读到
            # None，然后在 create 时撞唯一约束。回查能让后到的请求收敛。
            duplicate = NodeStorageDataRootChange.objects.filter(
                node=current, requested_by=actor, idempotency_key=key,
            ).first()
            if duplicate is not None:
                if not _same_request(duplicate):
                    raise StorageError(
                        "IDEMPOTENCY_CONFLICT",
                        "同一幂等键已用于不同的目标或迁移选项，请换用新的幂等键",
                        409,
                    )
                return duplicate
            # 不同键撞**活动变更** → 409（不是 NODE_BUSY：这不是"节点在跑任务"，
            # 而是"已有另一个待执行的变更"，运维需要先处理它）。
            active = NodeStorageDataRootChange.objects.filter(
                node=current, status__in=NodeStorageDataRootChange.ACTIVE_STATUSES,
            ).first()
            if active is not None:
                raise StorageError(
                    "CHANGE_CONFLICT",
                    "该节点已有进行中的数据目录变更，请等其结束后再提交",
                    409,
                )
            # 同根短路只用**已确认生效的根**（applied_root）：data_root 是
            # "期望值"，首次切换时它就是目标本身，拿它比对会把任何请求都判成
            # 同根。没有活动变更（上面已判）且目标就是生效根时才真正无事可做。
            applied_root = str(config.applied_root or "")
            if applied_root and _same_path(normalized_target, applied_root, platform=platform):
                return NodeStorageDataRootChange.objects.create(
                    node=current,
                    requested_by=actor,
                    idempotency_key=key,
                    target_root=normalized_target,
                    migrate_existing=bool(migrate_existing),
                    status=NodeStorageDataRootChange.Status.SUCCEEDED,
                    result={"changed": False, "root": normalized_target},
                    completed_at=timezone.now(),
                )
            # 忙碌检查放在最后：它针对的是"节点上正在跑存储任务"，需要看到
            # 已排除幂等/活动冲突之后才判定。
            busy_reason = _node_storage_busy_reason(current)
            if busy_reason:
                raise StorageError(
                    "NODE_BUSY",
                    f"节点正在执行存储任务（{busy_reason}），请等其结束后再切根",
                    409,
                )
            change = NodeStorageDataRootChange.objects.create(
                node=current,
                requested_by=actor,
                idempotency_key=key,
                previous_root=config.applied_root,
                target_root=normalized_target,
                migrate_existing=bool(migrate_existing),
                status=NodeStorageDataRootChange.Status.PENDING,
                # 迁移可能长时间占用单节点互斥；必须有超时让运维能重新提交。
                deadline_at=timezone.now() + timedelta(minutes=60),
            )
            config.data_root = normalized_target
            config.migration_state = NodeStorageConfig.MigrationState.PENDING
            # 绑定本次变更：回执只有对得上这个 id 才允许改配置，防止旧请求的
            # 迟到回执把新一次的期望值/状态覆盖掉。
            config.active_change_id = change.change_id
            config.save(update_fields=["data_root", "migration_state", "active_change_id", "updated_at"])
    except IntegrityError as exc:
        # 不同键撞上"单节点只允许一个活动变更"的统一约束 → 409。
        raise StorageError("CHANGE_CONFLICT", "该节点已有进行中的数据目录变更", 409) from exc

    def _on_commit() -> None:
        """事务提交后把数据根变更下发到节点，失败时收敛变更与配置状态。"""
        try:
            res = default_storage_rpc.set_storage_config(
                str(current.uuid),
                request_id=str(change.change_id),
                data_root=change.target_root,
                migrate_existing=change.migrate_existing,
                expected_scopes=["workload", "cache", "retained"],
                actor_user_id=getattr(actor, "pk", None),
            )
            handle_storage_config_result(str(current.uuid), res)
        except Exception as exc:  # noqa: BLE001 - 下发失败需落状态
            Log.error(f"数据目录变更下发失败 change_id={change.change_id}: {exc}")
            # 先确认这次 update 真的命中了活跃态：下面的配置收敛必须基于
            # "本次确实把变更标失败"这一事实，否则配置会永远停在 pending。
            transitioned = NodeStorageDataRootChange.objects.filter(
                change_id=change.change_id,
                status__in=NodeStorageDataRootChange.ACTIVE_STATUSES,
            ).update(
                status=NodeStorageDataRootChange.Status.FAILED,
                error_code="DISPATCH_FAILED",
                error_message=str(exc)[:1024],
                completed_at=timezone.now(),
            )
            # 只标仍绑定本次变更的配置：期间可能有新请求已接管，
            # 无条件按 node 更新会把它一起标坏。
            # 只收敛仍未终态的变更：晚到的派发失败不能把已 SUCCEEDED 的行改坏。
            NodeStorageDataRootChange.objects.filter(
                change_id=change.change_id,
                status__in=NodeStorageDataRootChange.ACTIVE_STATUSES,
            ).update(
                status=NodeStorageDataRootChange.Status.FAILED,
                error_code="DISPATCH_FAILED",
                error_message=str(exc)[:1024],
                completed_at=timezone.now(),
            )
            # 只有本次确实把变更标记为失败（transitioned>0）才收敛配置：
            # 若节点已先回执成功，晚到的派发失败不该把成功结果改坏；
            # 反之命中了就必须收敛，否则配置会一直停在 pending。
            if transitioned:
                NodeStorageConfig.objects.filter(
                    node=current, active_change_id=change.change_id,
                ).update(migration_state=NodeStorageConfig.MigrationState.FAILED)
            return
        # 只在仍处 PENDING 时推进：节点可能非常快地回了回执，无条件更新会把
        # 已 SUCCEEDED 的行改回 RUNNING，界面就永远停在"执行中"。
        NodeStorageDataRootChange.objects.filter(
            change_id=change.change_id,
            status=NodeStorageDataRootChange.Status.PENDING,
        ).update(status=NodeStorageDataRootChange.Status.RUNNING)

    transaction.on_commit(_on_commit, robust=True)
    return change


def expire_data_root_changes() -> int:
    """把超时未回执的数据根变更标记为失败，释放单节点互斥。"""
    now = timezone.now()
    expired = NodeStorageDataRootChange.objects.filter(
        status__in=NodeStorageDataRootChange.ACTIVE_STATUSES,
        deadline_at__lt=now,
    )
    ids = list(expired.values_list("change_id", flat=True))
    if not ids:
        return 0
    # 必须再带一次状态过滤：从 SELECT 到 UPDATE 之间节点可能刚回了回执，
    # 无过滤的 update 会把已 SUCCEEDED 的行覆盖成 TIMEOUT。
    changed = NodeStorageDataRootChange.objects.filter(
        change_id__in=ids,
        status__in=NodeStorageDataRootChange.ACTIVE_STATUSES,
    ).update(
        status=NodeStorageDataRootChange.Status.TIMEOUT,
        error_code="CHANGE_TIMEOUT",
        error_message="数据目录变更超时未收到节点回执",
        completed_at=now,
    )
    if not changed:
        return 0
    # 只把仍处失败态的变更对应配置标记失败，不碰刚被回执改成成功的节点。
    # 只把**仍绑定在这次超时变更上**的配置标失败：若节点此后已经提交了新的
    # 切根请求（config.active_change_id 已指向新变更），把配置改成 failed 会
    # 误伤那个正在进行的请求。
    for change_id in NodeStorageDataRootChange.objects.filter(
        change_id__in=ids, status=NodeStorageDataRootChange.Status.TIMEOUT,
    ).values_list("change_id", flat=True):
        # 双重条件：变更仍为 TIMEOUT 且配置仍绑定它，才标失败。
        NodeStorageConfig.objects.filter(
            active_change_id=change_id,
            node__storage_data_root_changes__change_id=change_id,
            node__storage_data_root_changes__status=NodeStorageDataRootChange.Status.TIMEOUT,
        ).update(migration_state=NodeStorageConfig.MigrationState.FAILED)
    return changed


def audit_data_root_change(*, change: NodeStorageDataRootChange, actor, request, event: str) -> None:
    """写数据根目录变更审计。"""
    from src.apps.core.audit.publisher import default_audit_publisher

    try:
        default_audit_publisher.write(
            action_id="node_manager.storage_data_root",
            actor=actor,
            request=request,
            node=change.node,
            target_type="node_storage_data_root_change",
            target_id=str(change.change_id),
            related_node_uuid=str(change.node_id),
            content=f"数据目录变更 {event}",
            payload={
                "previous_root": change.previous_root,
                "target_root": change.target_root,
                "migrate_existing": change.migrate_existing,
                "status": change.status,
                "error_code": change.error_code,
            },
            idempotency_key=f"node-storage-root:{change.change_id}:{event}",
        )
    except Exception as exc:  # noqa: BLE001
        Log.warning(f"数据目录变更审计写入失败 change_id={change.change_id}: {exc}")


def reconcile_data_root_receipts(node_uuid: str, receipts: list) -> int:
    """按节点回执对账：把"面板判超时、节点实际已切根"的变更收敛。

    面板在等待超时后会把变更标为 FAILED/TIMEOUT，而节点可能在那之后才完成
    切根。重连时拉一次回执，凡是**有可信回执且根匹配**的变更都收敛为
    SUCCEEDED；没有回执的保持原状（不猜测）。

    Returns:
        实际收敛的变更数。
    """
    reconciled = 0
    # 平台决定路径归一语义：POSIX 面板管理 Windows 节点时必须用 Windows
    # 语义比较目标根，否则回执永远对不上、收敛失败。
    node = Node.objects.filter(uuid=node_uuid).first()
    platform = _node_platform(node) if node is not None else ""
    for receipt in receipts:
        if not isinstance(receipt, dict):
            continue
        try:
            change_id = uuid.UUID(str(receipt.get("request_id") or ""))
        except (TypeError, ValueError, AttributeError):
            continue
        # ok 必须是真正的布尔：字符串 "false"/"0" 经 bool() 会得到 True，
        # 把失败回执当成成功收敛。
        if not isinstance(receipt.get("ok"), bool):
            continue
        ok = receipt["ok"]
        root = str(receipt.get("root") or "")
        with transaction.atomic():
            change = NodeStorageDataRootChange.objects.select_for_update().filter(
                change_id=change_id, node_id=node_uuid,
            ).first()
            if change is None or change.status == NodeStorageDataRootChange.Status.SUCCEEDED:
                continue
            # 只有**超时/执行中/待下发**可被可信回执收敛；FAILED 是明确的
            # 失败终态，迟到的成功回执不得改写它（否则运维看到的状态会来回跳）。
            reconcilable = {
                NodeStorageDataRootChange.Status.TIMEOUT,
                NodeStorageDataRootChange.Status.RUNNING,
                NodeStorageDataRootChange.Status.PENDING,
            }
            if change.status not in reconcilable:
                Log.warning(
                    f"跳过终态对账 change_id={change_id} 状态={change.status}"
                )
                continue
            # **先判代际再动 change 行**：先改状态、后因乱序跳过配置更新时，
            # 会出现"变更行说 A 已成功、配置仍是 B"的自相矛盾——审计与
            # 运维看到两份互相打脸的事实。乱序旧回执应整条当作没收到。
            config_row = NodeStorageConfig.objects.select_for_update().filter(
                node_id=node_uuid,
            ).first()
            if config_row is not None and _is_stale_receipt(config_row, change):
                Log.warning(
                    f"跳过乱序的旧数据目录对账 change_id={change_id} "
                    f"提交时间早于已生效变更，变更行与配置均保持不变"
                )
                continue
            if ok:
                # 根**必须**非空且与本次变更目标一致才收敛。空根无法证明
                # 节点真的切到了目标位置，判成功会让面板显示一个错误的根。
                if not root or not _same_path(root, change.target_root, platform=platform):
                    Log.warning(
                        f"回执根缺失或与变更目标不一致，跳过对账 change_id={change_id} "
                        f"receipt={root!r} target={change.target_root}"
                    )
                    continue
                change.status = NodeStorageDataRootChange.Status.SUCCEEDED
                change.error_code = ""
                change.error_message = ""
            else:
                change.status = NodeStorageDataRootChange.Status.FAILED
                change.error_code = str(receipt.get("error_code") or "")[:64]
                change.error_message = str(receipt.get("message") or "")[:1024]
            change.result = {"reconciled": True, **({"root": root} if root else {})}
            change.completed_at = change.completed_at or timezone.now()
            change.save(update_fields=[
                "status", "result", "error_code", "error_message", "completed_at",
            ])
            # 配置行必须一起收敛：只改变更行会让面板显示"变更成功"而
            # `applied_root` 仍是旧值，后续切根会基于错误的当前根判断。
            #
            # **必须与直接回执共用同一条单调代际判据**：对账是重连后补收的
            # 迟到回执，其提交时间可能比已生效的那次更早。只判活动指针时，
            # 指针被清空后这里会把 `applied_root` 改回旧根（实测 B 成功落
            # /mnt/b，随后对账的超时 A 又落回 /mnt/a）。
            # 复用外层已加锁的配置行：不要再 select_for_update 一次（同一事务里
# 重复加锁没有意义，也容易让人误以为存在两道独立守卫）。
            config = config_row
            if config is not None and (
                config.active_change_id is None
                or config.active_change_id == change.change_id
            ):
                # 乱序已在上面拦截，这里不再重复判断。
                config.active_change_id = None
                if change.status == NodeStorageDataRootChange.Status.SUCCEEDED:
                    config.applied_root = change.target_root
                    config.previous_root = change.previous_root
                    config.migration_state = NodeStorageConfig.MigrationState.SWITCHED
                    config.applied_change_at = change.submitted_at
                else:
                    config.migration_state = NodeStorageConfig.MigrationState.FAILED
                config.last_result = change.result
                config.save(update_fields=[
                    "active_change_id", "applied_root", "previous_root",
                    "migration_state", "last_result", "applied_change_at", "updated_at",
                ])
            reconciled += 1
    return reconciled


def handle_storage_config_result(node_uuid: str, data: dict) -> None:
    """处理数据根目录切换回执。"""
    try:
        change_id = uuid.UUID(str(data.get("request_id") or ""))
    except (TypeError, ValueError, AttributeError):
        return
    ok = bool(data.get("ok"))
    body = data.get("data") if isinstance(data.get("data"), dict) else {}
    with transaction.atomic():
        change = NodeStorageDataRootChange.objects.select_for_update().filter(
            change_id=change_id, node_id=node_uuid,
        ).first()
        if change is None:
            return
        # 平台决定路径归一语义：POSIX 面板管理 Windows 节点时必须按 Windows
        # 语义比较，否则一条完全正确的回执会被判成 ROOT_MISMATCH。
        platform = _node_platform(change.node)
        # 终态守卫：超时/已成功/已失败的行不再被晚到的回执改写，否则会出现
        # "先判超时、晚回执又改成成功"的抖动，运维看到的状态不可信。
        if change.status not in NodeStorageDataRootChange.ACTIVE_STATUSES:
            Log.warning(
                f"忽略迟到的数据目录回执 change_id={change_id} "
                f"当前状态={change.status}"
            )
            return
        # 成功回执必须证明"节点真的切到了本次目标"：根非空且匹配。
        # 只信 `ok=True` 会让节点报错却标成功，`applied_root` 被写成错的。
        reported_root = str(body.get("root") or "")
        if ok and (not reported_root or not _same_path(reported_root, change.target_root, platform=platform)):
            Log.warning(
                f"回执成功但根缺失或不匹配 change_id={change_id} "
                f"reported={reported_root!r} target={change.target_root}"
            )
            change.status = NodeStorageDataRootChange.Status.FAILED
            change.error_code = "ROOT_MISMATCH"
            change.error_message = "节点回执的成功结果与本次目标根不一致"
            change.result = {"reported_root": reported_root}
            change.completed_at = timezone.now()
            change.save(update_fields=[
                "status", "result", "error_code", "error_message", "completed_at",
            ])
            # 配置行必须一起收敛：只改变更行会让配置停在 pending，后续切根
            # 会一直以为还有活动变更。
            config = NodeStorageConfig.objects.select_for_update().filter(
                node_id=node_uuid,
            ).first()
            if config is not None and (
                config.active_change_id is None
                or config.active_change_id == change.change_id
            ):
                config.active_change_id = None
                config.migration_state = NodeStorageConfig.MigrationState.FAILED
                config.last_result = {
                    "error_code": "ROOT_MISMATCH",
                    "error_message": change.error_message,
                }
                config.save(update_fields=[
                    "active_change_id", "migration_state", "last_result", "updated_at",
                ])
            return
        change.status = (
            NodeStorageDataRootChange.Status.SUCCEEDED if ok else NodeStorageDataRootChange.Status.FAILED
        )
        change.result = {key: body.get(key) for key in ("changed", "root", "previous_root", "migrated", "copied_bytes")}
        change.error_code = "" if ok else str(data.get("error_code") or "")[:64]
        change.error_message = "" if ok else str(data.get("message") or "")[:1024]
        change.completed_at = timezone.now()
        change.save(update_fields=["status", "result", "error_code", "error_message", "completed_at"])
        config = NodeStorageConfig.objects.select_for_update().filter(node_id=node_uuid).first()
        if config is None:
            return
        if config.active_change_id and config.active_change_id != change.change_id:
            Log.warning(
                f"忽略过期数据目录回执 change_id={change.change_id} "
                f"当前绑定={config.active_change_id}"
            )
            return
        # **单调代际**：活动指针被上一次成功后清空，此时晚到的**更旧**回执
        # 仍满足 ``active_change_id is None``，会把 applied_root 改回旧根
        # （B 成功后落 /mnt/b，再收到更早提交的 A 回执又落回 /mnt/a）。
        # 与重连对账共用同一条判据，避免只修一条路径。
        if _is_stale_receipt(config, change):
            watermark = config.applied_change_at
            Log.warning(
                f"忽略乱序的旧数据目录回执 change_id={change.change_id} "
                f"提交时间={change.submitted_at.isoformat()} "
                f"已生效={watermark.isoformat() if watermark else 'unknown'}"
            )
            return
        if ok:
            config.applied_root = change.target_root
            config.previous_root = change.previous_root
            config.migration_state = NodeStorageConfig.MigrationState.SWITCHED
            config.last_result = change.result
            config.applied_change_at = change.submitted_at
        else:
            config.migration_state = NodeStorageConfig.MigrationState.FAILED
            config.last_result = {"error_code": change.error_code, "error_message": change.error_message}
        config.save(update_fields=[
            "applied_root", "previous_root", "migration_state", "last_result",
            "applied_change_at", "updated_at",
        ])
    if change.requested_by_id:
        transaction.on_commit(
            lambda: audit_data_root_change(
                change=change, actor=change.requested_by, request=None,
                event="succeeded" if ok else "failed",
            ),
            robust=True,
        )


# --------------------------------------------------------------------- 空间预留


def submit_credential(
    *, node: Node, actor, request, kind: str, username: str, password: str, domain: str,
    idempotency_key: str,
) -> NodeStorageCredential:
    """把网络存储凭据下发到节点加密存储，返回凭据引用记录。

    面板不保存密码：这里只转发一次，数据库里只有节点回传的引用 ID，
    任何明文或密文都不落库。幂等键防止重复点击产生多条孤立凭据。
    """
    key = _validate_idempotency_key(idempotency_key)
    current = _online_node(node)
    require_switch(current, destructive=False)
    safe_kind = str(kind or "").strip()
    if safe_kind not in {"smb", "nfs", "iscsi"}:
        raise StorageError("INVALID_KIND", f"不支持的凭据类型: {safe_kind}")
    if not isinstance(password, str) or not password:
        raise StorageError("INVALID_PASSWORD", "密码不能为空")
    existing = NodeStorageCredential.objects.filter(
        node=current, requested_by=actor, idempotency_key=key,
    ).first()
    if existing is not None:
        return existing
    request_id = str(uuid.uuid5(
        uuid.NAMESPACE_URL,
        f"node-storage-credential:{current.uuid}:{actor.pk}:{key}",
    ))
    try:
        with transaction.atomic():
            record = NodeStorageCredential.objects.create(
                node=current,
                requested_by=actor,
                idempotency_key=key,
                request_id=request_id,
                kind=safe_kind,
                username=str(username or "")[:256],
                domain=str(domain or "")[:256],
                status=NodeStorageCredential.Status.PENDING,
            )
    except IntegrityError as exc:
        raise StorageError("CREDENTIAL_CONFLICT", "同一幂等键的凭据已存在", 409) from exc
    try:
        res = default_storage_rpc.put_credential(
            str(current.uuid),
            request_id=request_id,
            kind=safe_kind,
            username=str(username or "")[:256],
            password=password,
            domain=str(domain or "")[:256],
            actor_user_id=getattr(actor, "pk", None),
        )
        handle_storage_credential_result(str(current.uuid), res)
    except Exception as exc:  # noqa: BLE001 - 下发失败必须显式报错
        NodeStorageCredential.objects.filter(credential_id=record.credential_id).update(
            status=NodeStorageCredential.Status.FAILED,
            error_code="DISPATCH_FAILED",
            error_message=str(exc)[:1024],
            completed_at=timezone.now(),
        )
        raise StorageError("DISPATCH_FAILED", f"凭据下发失败: {exc}", 502) from exc
    from src.apps.core.audit.publisher import default_audit_publisher

    default_audit_publisher.write(
        action_id="node_manager.storage_credential",
        actor=actor,
        request=request,
        node=current,
        target_type="node_storage_credential",
        target_id=request_id,
        related_node_uuid=str(current.uuid),
        content=f"下发网络存储凭据（类型 {safe_kind}）",
        # 审计只记录类型与请求号，绝不写用户名以外的凭据内容。
        payload={"request_id": request_id, "kind": safe_kind},
        idempotency_key=f"node-storage-credential:{current.uuid}:{request_id}",
    )
    return record


def handle_storage_credential_result(node_uuid: str, data: dict) -> None:
    """处理凭据写入回执：把节点返回的引用 ID 落到记录上供调用方查询。

    失败回执按"节点 + 最近 pending"收敛——请求号不在记录上（凭据表以幂等键
    去重），而 pending 记录只可能来自刚刚这次下发。
    """
    ok = bool(data.get("ok"))
    reference = str(data.get("credential_ref") or "")[:64]
    request_id = str(data.get("request_id") or "")[:64]
    if not request_id:
        Log.warning(f"节点 {node_uuid} 的凭据回执缺少 request_id，已忽略")
        return
    # 按 request_id 精确配对：只按"节点 + pending"批量更新会在一节点并发提交
    # 多条凭据时把回执错标到另一条记录上。
    pending = NodeStorageCredential.objects.filter(
        node_id=node_uuid,
        request_id=request_id,
        status=NodeStorageCredential.Status.PENDING,
    )
    if not ok or not reference:
        pending.update(
            status=NodeStorageCredential.Status.FAILED,
            error_code=str(data.get("error_code") or "")[:64],
            error_message=str(data.get("message") or "")[:1024],
            completed_at=timezone.now(),
        )
        return
    pending.update(
        status=NodeStorageCredential.Status.STORED,
        credential_ref=reference,
        completed_at=timezone.now(),
    )


def refresh_reservation_usage(node: Node) -> int:
    """按挂载点实际占用刷新预留的 ``used_bytes``，超限标记为 violated。

    预留若没有真实使用量，界面上的"预留/已用"就永远是一对假数字。这里用最新
    快照的分区容量算每个挂载点的实际占用比例，再按该挂载点上各预留的占比分摊。
    """
    snapshot = (
        NodeStorageInventory.objects.filter(node=node, is_current=True)
        .order_by("-collected_at")
        .first()
    )
    if snapshot is None:
        return 0
    # 需要挂载点的绝对字节数才能算"某预留实际占了多少"，只知比例时
    # 任何按比例分摊的公式都无法表达超限（used 恒 ≤ reserved）。
    usage_by_mount: dict[str, tuple[int, int]] = {}
    for device in snapshot.devices or []:
        if not isinstance(device, dict):
            continue
        for part in device.get("partitions") or []:
            if not isinstance(part, dict):
                continue
            mount = str(part.get("mount_point") or "").strip()
            total = part.get("size_bytes")
            used = part.get("used_bytes")
            if mount and isinstance(total, int) and isinstance(used, int) and total > 0:
                usage_by_mount[mount] = (total, used)
    if not usage_by_mount:
        return 0
    updated = 0
    with transaction.atomic():
        # **VIOLATED 也必须进查询**：只取 ACTIVE 时超限行再也不会被重新
        # 评估，"容量回升后恢复 ACTIVE"的分支永远走不到（子代理第 6 轮
        # 实测：2×75 在 100 字节满盘上标 violated 后，换成 1000/100 的
        # 库存仍是 violated），而且 ACTIVE-only 的列表会把它们彻底藏起来。
        rows = list(NodeStorageReservation.objects.select_for_update().filter(
            node=node,
            state__in=(
                NodeStorageReservation.State.ACTIVE,
                NodeStorageReservation.State.VIOLATED,
            ),
        ))
        grouped: dict[str, list[NodeStorageReservation]] = {}
        for row in rows:
            grouped.setdefault(row.mount_point, []).append(row)
        for mount, reservations in grouped.items():
            measurement = usage_by_mount.get(mount)
            if measurement is None:
                continue
            mount_total, mount_used = measurement
            # 分配口径：每个预留按"预留量占该挂载点上**全部预留量之和**"的
            # 比例分摊实际占用。这才能表达超限：
            #   * 挂载点被非预留写入挤占时，used = mount_used × share 可以
            #     超过 reserved；
            #   * 多个预留**总量超过容量**时，各自 share 之和 > 1，按实际
            #     占用分摊后同样能超限。
            #
            # 早前公式 `min(used,total) × min(1, reserved/total)` 对任何合法
            # 整数恒 ≤ reserved，超限分支是**不可达**的（Codex 第 34 轮
            # 32-05 用真实 ORM 复现：100 字节满盘上两条各 75 字节预留都仍
            # active，且各显示 75）。
            total_reserved = sum(
                max(0, int(item.reserved_bytes or 0)) for item in reservations
            )
            if total_reserved <= 0:
                continue
            # **总量超容量**是独立于单行分摊的超限形态：所有预留加起来承诺的
            # 字节已超过物理容量，无论实际占用多少都不可能全部兑现。只看单行
            # 分摊看不出来（两条 75 字节在 100 字节盘上各分到 50，谁都不超
            # 自己的 75）。
            over_capacity = total_reserved > mount_total
            for row in reservations:
                share = int(row.reserved_bytes or 0) / total_reserved
                row.used_bytes = int(mount_used * share)
                if over_capacity or row.used_bytes > row.reserved_bytes:
                    row.state = NodeStorageReservation.State.VIOLATED
                else:
                    # 从超限恢复：容量回升或其它预留释放后必须能回到 active，
                    # 否则一次超限会永久留在 violated。
                    row.state = NodeStorageReservation.State.ACTIVE
                row.save(update_fields=["used_bytes", "state"])
                updated += 1
    return updated


def audit_reservation(*, row: NodeStorageReservation, actor, request, event: str) -> None:
    """写空间预留审计。"""
    from src.apps.core.audit.publisher import default_audit_publisher

    # **released 行的 owner_ref 是内部哨兵**（``__released__:<uuid>``），
    # 不是业务引用——审计里原样写会让运维误以为那是用户的 ref。
    owner_ref = (
        row.original_owner_ref if row.owner_ref.startswith(RELEASED_OWNER_REF_PREFIX) else row.owner_ref
    )
    try:
        default_audit_publisher.write(
            action_id="node_manager.storage_reservation",
            actor=actor,
            request=request,
            node=row.node,
            target_type="node_storage_reservation",
            target_id=str(row.reservation_id),
            related_node_uuid=str(row.node_id),
            content=f"空间预留 {event}",
            payload={
                "mount_point": row.mount_point,
                "owner_plugin": row.owner_plugin,
                "owner_ref": owner_ref,
                "reserved_bytes": row.reserved_bytes,
                "state": row.state,
            },
            idempotency_key=f"node-storage-resv:{row.reservation_id}:{event}",
        )
    except Exception as exc:  # noqa: BLE001
        Log.warning(f"空间预留审计写入失败 reservation_id={row.reservation_id}: {exc}")


def list_reservations(node: Node) -> list[dict[str, object]]:
    """列出节点上生效中与已超限的空间预留。

    **超限行必须仍可见**：只列 ACTIVE 会让一次超限把预留从界面与 API 里
    彻底藏起来，运维既看不到它、也无从处置（子代理第 6 轮实测）。
    """
    rows = NodeStorageReservation.objects.filter(
        node=node,
        state__in=(
            NodeStorageReservation.State.ACTIVE,
            NodeStorageReservation.State.VIOLATED,
        ),
    ).order_by("mount_point", "owner_plugin")
    return [
        {
            "reservation_id": str(row.reservation_id),
            "mount_point": row.mount_point,
            "owner_plugin": row.owner_plugin,
            "owner_ref": row.owner_ref,
            "reserved_bytes": row.reserved_bytes,
            "used_bytes": row.used_bytes,
            "state": row.state,
            "note": row.note,
            "created_at": row.created_at,
        }
        for row in rows
    ]


#: released 行的 ``owner_ref`` 前缀。槽位唯一约束是无条件的（OceanBase
#: 没有 partial index，条件唯一会被 Django MySQL 后端静默丢弃，见
#: ``NodeStorageReservation.Meta`` 注释），释放时把 ``owner_ref`` 重写成
#: ``__released__:<reservation_id>``——它含 UUID，永不与新行的业务
#: owner_ref 冲突；同一条 released 行重复释放值不变，天然幂等。
RELEASED_OWNER_REF_PREFIX = "__released__:"


def create_reservation(
    *, node: Node, actor, mount_point: str, owner_plugin: str, owner_ref: str,
    reserved_bytes: int, note: str = "",
) -> NodeStorageReservation:
    """创建一条空间预留。"""
    target = str(mount_point or "").strip()
    # 挂载点与数据根是**两套规则**：数据根必须是某个卷/共享下的子目录
    # （否则迁移/回收会作用于整个卷），而挂载点本身就是被挂载的卷根或共享根
    # （``D:\``、``\\\\server\\share``），必须放行。
    if not _is_absolute_mount_point(target) or len(target) > 512:
        raise StorageError("INVALID_MOUNT_POINT", "挂载点必须是绝对路径")
    if reserved_bytes <= 0:
        raise StorageError("INVALID_RESERVED_BYTES", "预留容量必须大于 0")
    owner = str(owner_plugin or "").strip()
    if not owner or len(owner) > 128:
        raise StorageError("INVALID_OWNER", "预留方不能为空")
    ref = str(owner_ref or "").strip()
    # **保留前缀必须拒绝**：``__released__:`` 是 release_reservation 写给
    # released 行的内部哨兵。服务端若放行，用户可创建一个"看起来像已释放"
    # 的 active 行；随后真正释放它时改写 owner_ref 会与本行自身撞无条件
    # 唯一约束（哨兵 = "__released__:<同一 id>"），抛裸 IntegrityError、
    # 行永久卡在 active（Codex 第 37 轮 MAJOR-6 真实 SQLite 复现）。
    if ref.startswith(RELEASED_OWNER_REF_PREFIX):
        raise StorageError("INVALID_OWNER_REF", "预留引用不能使用保留前缀")
    try:
        with transaction.atomic():
            return NodeStorageReservation.objects.create(
                node=node,
                mount_point=target,
                owner_plugin=owner,
                owner_ref=ref[:128],
                reserved_bytes=int(reserved_bytes),
                note=str(note or "")[:512],
                created_by=actor,
            )
    except IntegrityError as exc:
        raise StorageError("RESERVATION_CONFLICT", "该挂载点上同一预留方已存在生效预留", 409) from exc


def release_reservation(*, node: Node, reservation_id: str) -> NodeStorageReservation:
    """释放一条预留。"""
    try:
        identifier = uuid.UUID(str(reservation_id))
    except (TypeError, ValueError, AttributeError) as exc:
        raise StorageError("RESERVATION_NOT_FOUND", "预留不存在", 404) from exc
    with transaction.atomic():
        row = NodeStorageReservation.objects.select_for_update().filter(
            reservation_id=identifier, node=node,
        ).first()
        if row is None:
            raise StorageError("RESERVATION_NOT_FOUND", "预留不存在", 404)
        # **VIOLATED 也必须可释放**：超限行会出现在列表里、界面还给它渲染
        # "释放"按钮，但原先只允许 ACTIVE 转入 RELEASED —— 点下去返回 200
        # 却什么都没做，该行永久卡在 violated 且无法清理（子代理第 7 轮实测）。
        releasable = {
            NodeStorageReservation.State.ACTIVE,
            NodeStorageReservation.State.VIOLATED,
        }
        if row.state not in releasable:
            return row
        row.state = NodeStorageReservation.State.RELEASED
        row.released_at = timezone.now()
        # **released 行必须让出槽位键**：唯一约束是无条件的（三库一致），
        # 不改 owner_ref 的话，同 owner_ref 的新预留会撞唯一约束建不进去。
        # 重写成含 reservation_id 的哨兵值：全局唯一、幂等，且没有任何
        # 读取方消费 released 行的 owner_ref（列表/汇总都只取未释放行）。
        # 原业务引用保存到 original_owner_ref 供审计与展示。
        row.original_owner_ref = row.owner_ref
        row.owner_ref = f"{RELEASED_OWNER_REF_PREFIX}{row.reservation_id}"
        row.save(update_fields=["state", "released_at", "owner_ref", "original_owner_ref"])
    return row


def reservation_summary(node: Node) -> dict[str, object]:
    """按挂载点聚合预留量，供容量总览展示。"""
    summary: dict[str, dict[str, object]] = {}
    for row in NodeStorageReservation.objects.filter(
        node=node,
        state__in=(
            NodeStorageReservation.State.ACTIVE,
            NodeStorageReservation.State.VIOLATED,
        ),
    ):
        entry = summary.setdefault(row.mount_point, {"mount_point": row.mount_point, "reserved_bytes": 0, "owners": 0})
        entry["reserved_bytes"] = int(entry["reserved_bytes"]) + row.reserved_bytes
        entry["owners"] = int(entry["owners"]) + 1
    return {"reservations": list(summary.values())}


# --------------------------------------------------------------------- 总览


def storage_overview(nodes) -> dict[str, object]:
    """跨节点存储总览：容量、可回收估算、健康异常数。

    只返回调用方已获授权访问的节点集合，调用方负责传入过滤后的 queryset。
    """
    node_ids = list(nodes.values_list("uuid", flat=True))
    snapshots: dict[str, NodeStorageInventory] = {}
    for snapshot in NodeStorageInventory.objects.filter(node_id__in=node_ids, is_current=True):
        snapshots[str(snapshot.node_id)] = snapshot
    health_counts: dict[str, int] = {}
    for row in NodeStorageHealth.objects.filter(node_id__in=node_ids).order_by("node_id", "-collected_at"):
        # 只统计每台设备最新一条，避免历史告警无限累计。
        key = f"{row.node_id}:{row.device_fingerprint}"
        if key in health_counts:
            continue
        health_counts[key] = 0 if row.status in {"passed", "unknown"} else 1
    # 超限的预留仍然占着承诺容量，总览必须计入（否则一次超限会让总量凭空
    # 变小，运维看到的"可用"是假的）。
    reservations = NodeStorageReservation.objects.filter(
        node_id__in=node_ids,
        state__in=(
            NodeStorageReservation.State.ACTIVE,
            NodeStorageReservation.State.VIOLATED,
        ),
    ).values_list("reserved_bytes", flat=True)
    devices_total = 0
    capacity_total = 0
    for snapshot in snapshots.values():
        for device in snapshot.devices or []:
            if not isinstance(device, dict):
                continue
            devices_total += 1
            capacity_total += int(device.get("size_bytes") or 0)
    return {
        "node_count": len(node_ids),
        "nodes_with_inventory": len(snapshots),
        "device_count": devices_total,
        "capacity_bytes": capacity_total,
        "unhealthy_devices": sum(health_counts.values()),
        "reserved_bytes": sum(int(value or 0) for value in reservations),
    }


def dispatch_storage_collection(limit: int = 200) -> dict[str, object]:
    """为在线且协议达标的节点批量下发存储采集。

    只下发请求、不等结果：节点回传后由 WebSocket 处理器落库。单节点失败
    不影响其余节点，且失败原因计入返回值便于运维定位。
    """
    from src.apps.node_manager.services.storage_settings import disk_management_flags

    if not disk_management_flags()["enable_read"]:
        return {"status": "disabled", "dispatched": 0, "skipped": 0}
    candidates = (
        Node_BaseInfo.objects.filter(online=True, node__protocol_version__gte=REQUIRED_PROTOCOL_VERSION)
        .select_related("node")
        .order_by("node_id")[:limit]
    )
    dispatched = 0
    skipped = 0
    for base_info in candidates:
        node = base_info.node
        if not bool(_safe_flags(node).get("storage_inventory", True)):
            skipped += 1
            continue
        try:
            request_id = str(uuid.uuid4())
            res = default_storage_rpc.collect_inventory(str(node.uuid), request_id=request_id)
            handle_storage_inventory_result(str(node.uuid), res)
            dispatched += 1
        except Exception as exc:  # noqa: BLE001 - 单节点失败不影响批量
            skipped += 1
            Log.warning(f"节点 {node.uuid} 磁盘信息采集下发失败: {type(exc).__name__}: {exc}")
    return {"status": "dispatched", "dispatched": dispatched, "skipped": skipped}


def expire_storage_operations() -> int:
    """把超时的磁盘操作标记为失败，释放单节点互斥。"""
    now = timezone.now()
    return NodeStorageOperation.objects.filter(
        status__in=NodeStorageOperation.ACTIVE_STATUSES,
        deadline_at__lt=now,
    ).update(
        status=NodeStorageOperation.Status.TIMEOUT,
        error_code="OPERATION_TIMEOUT",
        error_message="操作超时未收到节点回执",
        completed_at=now,
    )


def dispatch_docker_builder_prune(limit: int = 200) -> dict[str, object]:
    """在磁盘压力达到阈值时，向在线且启用 Docker 管理的节点下发构建缓存清理。

    阈值与保留量都来自设置：低于阈值时完全不下发，避免定时任务把本还可用的
    构建缓存清掉，导致每次训练都重新构建。
    """
    from src.apps.node_manager.services.storage_settings import storage_settings

    settings = storage_settings()
    if not settings["docker_prune_enabled"]:
        return {"status": "disabled", "dispatched": 0, "skipped": 0}
    threshold = int(settings["docker_prune_threshold_percent"])
    keep_gb = int(settings["docker_builder_cache_gb"])
    candidates = (
        Node_BaseInfo.objects.filter(online=True, node__protocol_version__gte=REQUIRED_PROTOCOL_VERSION)
        .select_related("node")
        .order_by("node_id")[:limit]
    )
    dispatched = 0
    skipped = 0
    for base_info in candidates:
        node = base_info.node
        if not bool(_safe_flags(node).get("docker_manager", False)):
            skipped += 1
            continue
        snapshot = (
            NodeStorageInventory.objects.filter(node=node, is_current=True)
            .order_by("-collected_at")
            .first()
        )
        if snapshot is None:
            skipped += 1
            continue
        used_percent = _max_disk_used_percent(snapshot)
        if used_percent is None or used_percent < threshold:
            skipped += 1
            continue
        try:
            request_id = str(uuid.uuid4())
            default_docker_rpc.builder_prune(str(node.uuid), request_id=request_id, keep_storage_gb=keep_gb)
            dispatched += 1
        except Exception as exc:  # noqa: BLE001 - 单节点失败不影响其余
            skipped += 1
            Log.warning(f"节点 {node.uuid} 构建缓存清理下发失败: {type(exc).__name__}: {exc}")
    return {"status": "dispatched", "dispatched": dispatched, "skipped": skipped}


def _max_disk_used_percent(snapshot: NodeStorageInventory) -> float | None:
    """从快照里取最高磁盘使用率；缺数据返回 None 而不是 0。

    模型只持久化 devices / raids / network_mounts / warnings——``mounts``
    仅存在于上报报文，未落库，因此这里从设备容量与其已用推导。推导不出来
    就返回 None，让调用方按"无数据"处理，而不是当成 0% 去触发清理。
    """
    percentages: list[float] = []
    for device in snapshot.devices or []:
        if not isinstance(device, dict):
            continue
        total = device.get("size_bytes")
        used = device.get("used_bytes")
        if isinstance(total, int) and isinstance(used, int) and total > 0:
            percentages.append(min(100.0, max(0.0, used / total * 100)))
        # 整盘分区（无整盘挂载点）时设备级 used 为空，占用其实在分区上；
        # 只看设备级会让 Docker 阈值判定永远拿不到数据。
        for part in device.get("partitions") or []:
            if not isinstance(part, dict):
                continue
            part_total = part.get("size_bytes")
            part_used = part.get("used_bytes")
            if isinstance(part_total, int) and isinstance(part_used, int) and part_total > 0:
                percentages.append(min(100.0, max(0.0, part_used / part_total * 100)))
    return max(percentages) if percentages else None
