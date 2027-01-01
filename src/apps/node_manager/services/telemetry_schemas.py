"""节点遥测与基础信息结构校验。"""
from __future__ import annotations

from dataclasses import dataclass, field
import math
from typing import List, Mapping, Optional


MAX_CPU_CORES = 4096
MAX_DISK_PARTITIONS = 256
MAX_NETWORK_INTERFACES = 256
MAX_ACCELERATORS = 128
MAX_NODE_STRING_LENGTH = 100
MAX_NODE_HOSTNAME_LENGTH = 255
MAX_SYSTEM_BUILD_VERSION_LENGTH = 255
MAX_ACCELERATOR_STRING_LENGTH = 128
MAX_BYTES = (1 << 63) - 1
MAX_UNIX_TIMESTAMP_SECONDS = 253402300799


def _is_number(value: object) -> bool:
    """判断值是否为有限数字（排除 bool 与非有限浮点）。"""
    return isinstance(value, (int, float)) and not isinstance(value, bool) and math.isfinite(value)


def _is_non_negative_integer(value: object) -> bool:
    """判断值是否为不超过 BIGINT 上限的非负整数（排除 bool）。"""
    return isinstance(value, int) and not isinstance(value, bool) and 0 <= value <= MAX_BYTES


def _validate_bigint(value: object, label: str) -> list[str]:
    """校验值为 BIGINT 范围内的非负整数。

    Args:
        value: 待校验的值。
        label: 错误信息中使用的字段标签。

    Returns:
        错误信息列表，全部合法时为空列表。
    """
    if not isinstance(value, int) or isinstance(value, bool):
        return [f"{label} 必须是整数"]
    if value < 0:
        return [f"{label} 不能为负: {value}"]
    if value > MAX_BYTES:
        return [f"{label} 超出 BIGINT 范围"]
    return []


def _unknown_field_errors(label: str, data: Mapping[str, object], allowed: frozenset[str]) -> list[str]:
    """返回数据中超出允许字段集合的未知字段错误列表。"""
    return [f"{label} 包含未知字段: {field}" for field in sorted(set(data) - allowed)]


def _required_field_errors(label: str, data: Mapping[str, object], required: frozenset[str]) -> list[str]:
    """返回数据中缺失的必填字段错误列表。"""
    return [f"{label}.{field} 缺失" for field in sorted(required - set(data))]


def _validate_string(value: object, label: str, maximum: int = MAX_NODE_STRING_LENGTH) -> list[str]:
    """校验值为字符串且长度不超过上限，返回错误信息列表。"""
    if not isinstance(value, str):
        return [f"{label} 必须是字符串"]
    if len(value) > maximum:
        return [f"{label} 长度超过上限 {maximum}"]
    return []


@dataclass
class CpuData:
    """CPU 遥测数据：总体使用率与每核使用率。"""

    usage: float = 0.0
    core_usage: List[float] = field(default_factory=list)

    def validate(self) -> List[str]:
        """校验 CPU 数据，返回错误信息列表。

        Returns:
            使用率越界、类型错误或核数超限等错误信息；合法时为空列表。
        """
        errors = []
        if not _is_number(self.usage):
            errors.append("cpu.usage 必须是数字")
        elif not (0 <= self.usage <= 100):
            errors.append(f"cpu.usage 超出范围 [0, 100]: {self.usage}")
        if not isinstance(self.core_usage, list):
            errors.append("cpu.core_usage 必须是数组")
        else:
            for i, v in enumerate(self.core_usage):
                if not _is_number(v):
                    errors.append(f"cpu.core_usage[{i}] 必须是数字")
                elif not (0 <= v <= 100):
                    errors.append(f"cpu.core_usage[{i}] 超出范围 [0, 100]: {v}")
            if len(self.core_usage) > MAX_CPU_CORES:
                errors.append(f"cpu.core_usage 数量超过上限 {MAX_CPU_CORES}")
        return errors


@dataclass
class MemoryData:
    """内存遥测数据：总量与已用量（字节）。"""

    total: int = 0
    used: int = 0

    def validate(self) -> List[str]:
        """校验内存字段为 BIGINT 范围内的非负整数，返回错误列表。"""
        return _validate_bigint(self.total, "memory.total") + _validate_bigint(self.used, "memory.used")


@dataclass
class SwapData:
    """Swap 遥测数据：总量与已用量（字节）。"""

    total: int = 0
    used: int = 0

    def validate(self) -> List[str]:
        """校验 Swap 字段为 BIGINT 范围内的非负整数，返回错误列表。"""
        return _validate_bigint(self.total, "swap.total") + _validate_bigint(self.used, "swap.used")


@dataclass
class IoData:
    """磁盘 IO 遥测数据：累计读写字节数。"""

    read_bytes: int = 0
    write_bytes: int = 0

    def validate(self) -> List[str]:
        """校验磁盘 IO 字段为 BIGINT 范围内的非负整数，返回错误列表。"""
        return _validate_bigint(self.read_bytes, "disk.io.read_bytes") + _validate_bigint(self.write_bytes, "disk.io.write_bytes")


@dataclass
class DiskData:
    """磁盘遥测数据：分区列表与 IO 统计。"""

    partition_list: List[dict] = field(default_factory=list)
    io: Optional[IoData] = None

    def validate(self) -> List[str]:
        """校验分区列表与 IO 数据，返回错误信息列表。"""
        errors = []
        if not isinstance(self.partition_list, list):
            errors.append("disk.partition_list 必须是数组")
        if self.io is None:
            errors.append("disk.io 缺失")
        elif isinstance(self.io, IoData):
            errors.extend(self.io.validate())
        elif isinstance(self.io, dict):
            io = IoData(**{k: self.io.get(k, 0) for k in ("read_bytes", "write_bytes")})
            errors.extend(io.validate())
        return errors


@dataclass
class NetworkInterface:
    """单个网卡的网络计数：名称、发送与接收字节数。"""

    name: str = ""
    bytes_sent: int = 0
    bytes_recv: int = 0

    def validate(self) -> List[str]:
        """校验网卡名非空且计数字段合法，返回错误信息列表。"""
        errors = []
        if not isinstance(self.name, str) or not self.name:
            errors.append("network 接口名必须是非空字符串")
        errors.extend(_validate_bigint(self.bytes_sent, f"{self.name}.bytes_sent"))
        errors.extend(_validate_bigint(self.bytes_recv, f"{self.name}.bytes_recv"))
        return errors


@dataclass
class NetworkData:
    """网络遥测数据：网卡计数列表。"""

    io: List[NetworkInterface] = field(default_factory=list)

    def validate(self) -> List[str]:
        """校验网卡列表数量与各条目字段，返回错误信息列表。"""
        errors = []
        if not isinstance(self.io, list):
            errors.append("network.io 必须是数组")
        else:
            if len(self.io) > MAX_NETWORK_INTERFACES:
                errors.append(f"network.io 数量超过上限 {MAX_NETWORK_INTERFACES}")
            for iface in self.io:
                if isinstance(iface, dict):
                    ni = NetworkInterface(
                        name=iface.get("name", iface.get("port_name", "")),
                        bytes_sent=iface.get("bytes_sent", iface.get("sent", 0)),
                        bytes_recv=iface.get("bytes_recv", iface.get("recv", 0)),
                    )
                    errors.extend(ni.validate())
                elif isinstance(iface, NetworkInterface):
                    errors.extend(iface.validate())
        return errors


@dataclass
class LoadavgData:
    """系统负载遥测数据：1/5/15 分钟负载均值。"""

    load1: float = 0.0
    load5: float = 0.0
    load15: float = 0.0

    def validate(self) -> List[str]:
        """校验三个负载值均为非负数字，返回错误信息列表。"""
        errors = []
        if not _is_number(self.load1) or self.load1 < 0:
            errors.append("loadavg.load1 必须是数字")
        if not _is_number(self.load5) or self.load5 < 0:
            errors.append("loadavg.load5 必须是数字")
        if not _is_number(self.load15) or self.load15 < 0:
            errors.append("loadavg.load15 必须是数字")
        return errors


@dataclass
class TelemetryPayload:
    """节点遥测数据完整结构。"""

    cpu: Optional[CpuData] = None
    memory: Optional[MemoryData] = None
    swap: Optional[SwapData] = None
    disk: Optional[DiskData] = None
    network: Optional[NetworkData] = None
    loadavg: Optional[LoadavgData] = None

    def validate(self) -> List[str]:
        """校验六族遥测数据均存在且合法，返回错误信息列表。"""
        errors = []
        if self.cpu is None:
            errors.append("cpu 缺失")
        else:
            errors.extend(self.cpu.validate())
        if self.memory is None:
            errors.append("memory 缺失")
        else:
            errors.extend(self.memory.validate())
        if self.swap is None:
            errors.append("swap 缺失")
        else:
            errors.extend(self.swap.validate())
        if self.disk is None:
            errors.append("disk 缺失")
        else:
            errors.extend(self.disk.validate())
        if self.network is None:
            errors.append("network 缺失")
        else:
            errors.extend(self.network.validate())
        if self.loadavg is None:
            errors.append("loadavg 缺失")
        else:
            errors.extend(self.loadavg.validate())
        return errors


_TELEMETRY_FIELDS = frozenset({"cpu", "memory", "swap", "disk", "network", "loadavg", "accelerators"})
_CPU_FIELDS = frozenset({"usage", "core_usage"})
_MEMORY_FIELDS = frozenset({"total", "used"})
_SWAP_FIELDS = frozenset({"total", "used"})
_DISK_FIELDS = frozenset({"partition_list", "io"})
_DISK_IO_FIELDS = frozenset({"read_bytes", "write_bytes"})
_DISK_PARTITION_FIELDS = frozenset({"device", "mount_point", "fs_type", "total", "used", "free"})
_NETWORK_FIELDS = frozenset({"io"})
_NETWORK_COUNTER_FIELDS = frozenset({"bytes_sent", "bytes_recv"})
_ACCELERATOR_FIELDS = frozenset({"type", "vendor", "index", "name", "uuid", "usage", "memory", "temperature", "power", "source"})
_ACCELERATOR_MEMORY_FIELDS = frozenset({"total", "used", "usage"})


def _validate_disk_partitions(partitions: object, label: str = "disk.partition_list") -> list[str]:
    """校验磁盘分区列表：数量上限、字段类型与挂载点去重。

    Args:
        partitions: 待校验的分区数据。
        label: 错误信息中使用的字段标签。

    Returns:
        错误信息列表，全部合法时为空列表。
    """
    if not isinstance(partitions, list):
        return [f"{label} 必须是数组"]
    errors: list[str] = []
    if len(partitions) > MAX_DISK_PARTITIONS:
        errors.append(f"{label} 数量超过上限 {MAX_DISK_PARTITIONS}")
    seen_mount_points: set[str] = set()
    for index, partition in enumerate(partitions):
        item_label = f"{label}[{index}]"
        if not isinstance(partition, dict):
            errors.append(f"{item_label} 必须是对象")
            continue
        errors.extend(_unknown_field_errors(item_label, partition, _DISK_PARTITION_FIELDS))
        for field in ("device", "mount_point", "fs_type"):
            if field in {"device", "mount_point"} and field not in partition:
                errors.append(f"{item_label}.{field} 缺失")
            elif field in partition:
                errors.extend(_validate_string(partition[field], f"{item_label}.{field}"))
        mount_point = partition.get("mount_point")
        if isinstance(mount_point, str) and mount_point:
            if mount_point in seen_mount_points:
                errors.append(f"{item_label}.mount_point 重复: {mount_point}")
            seen_mount_points.add(mount_point)
        for field in ("total", "used"):
            errors.extend(_validate_bigint(partition.get(field), f"{item_label}.{field}"))
        free = partition.get("free")
        if free is not None:
            errors.extend(_validate_bigint(free, f"{item_label}.free"))
    return errors


def _validate_accelerators(accelerators: object) -> list[str]:
    """校验加速器列表：数量上限、字段类型与取值范围（None 视为无加速器）。

    Args:
        accelerators: 待校验的加速器数据。

    Returns:
        错误信息列表，全部合法时为空列表。
    """
    if accelerators is None:
        return []
    if not isinstance(accelerators, list):
        return ["accelerators 必须是数组"]
    errors: list[str] = []
    if len(accelerators) > MAX_ACCELERATORS:
        errors.append(f"accelerators 数量超过上限 {MAX_ACCELERATORS}")
    for index, accelerator in enumerate(accelerators):
        label = f"accelerators[{index}]"
        if not isinstance(accelerator, dict):
            errors.append(f"{label} 必须是对象")
            continue
        errors.extend(_unknown_field_errors(label, accelerator, _ACCELERATOR_FIELDS))
        for field in ("type", "vendor", "name", "uuid", "source"):
            if field in accelerator:
                errors.extend(_validate_string(accelerator[field], f"{label}.{field}", MAX_ACCELERATOR_STRING_LENGTH))
        if "index" in accelerator and not _is_non_negative_integer(accelerator["index"]):
            errors.append(f"{label}.index 必须是非负整数")
        if "usage" in accelerator and (not _is_number(accelerator["usage"]) or not 0 <= accelerator["usage"] <= 100):
            errors.append(f"{label}.usage 必须是 [0, 100] 内的数字")
        for field in ("temperature", "power"):
            if field in accelerator and not _is_number(accelerator[field]):
                errors.append(f"{label}.{field} 必须是数字")
        memory = accelerator.get("memory")
        if memory is not None:
            if not isinstance(memory, dict):
                errors.append(f"{label}.memory 必须是对象")
            else:
                errors.extend(_unknown_field_errors(f"{label}.memory", memory, _ACCELERATOR_MEMORY_FIELDS))
                for field in ("total", "used"):
                    if field in memory:
                        errors.extend(_validate_bigint(memory[field], f"{label}.memory.{field}"))
                if "usage" in memory and (not _is_number(memory["usage"]) or not 0 <= memory["usage"] <= 100):
                    errors.append(f"{label}.memory.usage 必须是 [0, 100] 内的数字")
    return errors


def parse_telemetry_payload(data: dict) -> tuple[Optional[TelemetryPayload], List[str]]:
    """从节点上报 payload 解析遥测数据，拒绝未知字段与无界集合。"""
    if not isinstance(data, dict):
        return None, ["payload 必须是对象"]

    errors = _unknown_field_errors("payload", data, _TELEMETRY_FIELDS)

    cpu = None
    cpu_data = data.get("cpu")
    if isinstance(cpu_data, dict):
        errors.extend(_unknown_field_errors("cpu", cpu_data, _CPU_FIELDS))
        errors.extend(_required_field_errors("cpu", cpu_data, _CPU_FIELDS))
        cpu = CpuData(usage=cpu_data.get("usage", 0), core_usage=cpu_data.get("core_usage", []))
    else:
        errors.append("cpu 字段缺失或格式错误")

    memory = None
    memory_data = data.get("memory")
    if isinstance(memory_data, dict):
        errors.extend(_unknown_field_errors("memory", memory_data, _MEMORY_FIELDS))
        errors.extend(_required_field_errors("memory", memory_data, _MEMORY_FIELDS))
        memory = MemoryData(total=memory_data.get("total", 0), used=memory_data.get("used", 0))
    else:
        errors.append("memory 字段缺失或格式错误")

    swap = None
    swap_data = data.get("swap")
    if isinstance(swap_data, dict):
        errors.extend(_unknown_field_errors("swap", swap_data, _SWAP_FIELDS))
        errors.extend(_required_field_errors("swap", swap_data, _SWAP_FIELDS))
        swap = SwapData(total=swap_data.get("total", 0), used=swap_data.get("used", 0))
    else:
        errors.append("swap 字段缺失或格式错误")

    disk = None
    disk_data = data.get("disk")
    if isinstance(disk_data, dict):
        errors.extend(_unknown_field_errors("disk", disk_data, _DISK_FIELDS))
        errors.extend(_required_field_errors("disk", disk_data, _DISK_FIELDS))
        partitions = disk_data.get("partition_list", [])
        errors.extend(_validate_disk_partitions(partitions))
        io_data = disk_data.get("io")
        io = None
        if isinstance(io_data, dict):
            errors.extend(_unknown_field_errors("disk.io", io_data, _DISK_IO_FIELDS))
            errors.extend(_required_field_errors("disk.io", io_data, _DISK_IO_FIELDS))
            io = IoData(read_bytes=io_data.get("read_bytes", 0), write_bytes=io_data.get("write_bytes", 0))
        else:
            errors.append("disk.io 字段缺失或格式错误")
        disk = DiskData(partition_list=partitions, io=io)
    else:
        errors.append("disk 字段缺失或格式错误")

    network = None
    network_data = data.get("network")
    if isinstance(network_data, dict):
        errors.extend(_unknown_field_errors("network", network_data, _NETWORK_FIELDS))
        io_data = network_data.get("io")
        interfaces: list[NetworkInterface] = []
        if isinstance(io_data, dict):
            if len(io_data) > MAX_NETWORK_INTERFACES:
                errors.append(f"network.io 数量超过上限 {MAX_NETWORK_INTERFACES}")
            for name, counters in io_data.items():
                label = f"network.io.{name}"
                if not isinstance(name, str) or not name or len(name) > MAX_NODE_STRING_LENGTH:
                    errors.append(f"{label} 接口名非法")
                if not isinstance(counters, dict):
                    errors.append(f"{label} 必须是对象")
                    continue
                errors.extend(_unknown_field_errors(label, counters, _NETWORK_COUNTER_FIELDS))
                for field_name in _NETWORK_COUNTER_FIELDS:
                    if field_name not in counters:
                        errors.append(f"{label}.{field_name} 缺失")
                interfaces.append(NetworkInterface(
                    name=name,
                    bytes_sent=counters.get("bytes_sent", 0),
                    bytes_recv=counters.get("bytes_recv", 0),
                ))
        else:
            errors.append("network.io 字段缺失或格式错误")
        network = NetworkData(io=interfaces)
    else:
        errors.append("network 字段缺失或格式错误")

    loadavg = None
    load_data = data.get("loadavg")
    if isinstance(load_data, list) and len(load_data) == 3:
        loadavg = LoadavgData(load1=load_data[0], load5=load_data[1], load15=load_data[2])
    else:
        errors.append("loadavg 必须是包含三个数值的数组")

    errors.extend(_validate_accelerators(data.get("accelerators", [])))
    payload = TelemetryPayload(cpu=cpu, memory=memory, swap=swap, disk=disk, network=network, loadavg=loadavg)
    errors.extend(payload.validate())
    return payload, errors


_REFRESH_FIELDS = frozenset({"system", "system_release", "system_build_version", "hostname", "boot_time", "cpu", "memory_total", "disks", "system_profile", "storage_total_bytes", "storage_free_bytes"})
_REFRESH_CPU_FIELDS = frozenset({"architecture", "processor", "core", "model"})
_SYSTEM_PROFILE_FIELDS = frozenset({"os_family", "product_name", "version", "build_version", "architecture", "system_role", "linux_id", "id_like", "version_id", "version_codename", "pretty_name", "init_system", "package_manager", "execution_identity", "elevated", "supports_sudo", "capabilities", "support_state", "reboot_required", "windows_update_api_supported", "windows_update_service_state", "windows_update_policy_state", "windows_update_wsus_managed"})


@dataclass(frozen=True)
class NodeRefreshInfoPayload:
    """节点基础信息上报的解析结果（不可变）。"""

    system: str
    system_release: str
    system_build_version: str
    hostname: str
    boot_time: str | None
    architecture: str
    processor_count: int
    core_count: int
    memory_total: int
    disks: tuple[dict, ...] | None
    system_profile: dict[str, object] | None
    cpu_model: str = ""
    storage_total_bytes: int = 0
    storage_free_bytes: int = 0


def parse_node_refresh_info_payload(data: dict) -> tuple[Optional[NodeRefreshInfoPayload], List[str]]:
    """解析节点基础信息上报，只接受声明的字段。"""
    if not isinstance(data, dict):
        return None, ["payload 必须是对象"]

    errors = _unknown_field_errors("payload", data, _REFRESH_FIELDS)
    values: dict[str, object] = {}
    string_limits = {
        "system": MAX_NODE_STRING_LENGTH,
        "system_release": MAX_NODE_STRING_LENGTH,
        "system_build_version": MAX_SYSTEM_BUILD_VERSION_LENGTH,
        "hostname": MAX_NODE_HOSTNAME_LENGTH,
    }
    for field_name, maximum in string_limits.items():
        if field_name not in data:
            errors.append(f"{field_name} 缺失")
            value = ""
        else:
            value = data[field_name]
            errors.extend(_validate_string(value, field_name, maximum))
        values[field_name] = value

    cpu_data = data.get("cpu", {})
    if not isinstance(cpu_data, dict):
        errors.append("cpu 字段必须是对象")
        cpu_data = {}
    else:
        errors.extend(_unknown_field_errors("cpu", cpu_data, _REFRESH_CPU_FIELDS))
    if "architecture" not in cpu_data:
        errors.append("cpu.architecture 缺失")
        architecture = ""
    else:
        architecture = cpu_data["architecture"]
        errors.extend(_validate_string(architecture, "cpu.architecture", 50))
    values["architecture"] = architecture
    from src.apps.node_manager.utils.nodeUtil import parse_non_negative_uint64
    values["cpu_model"] = cpu_data.get("model", "")
    if not isinstance(values["cpu_model"], str) or len(values["cpu_model"]) > 160:
        errors.append("cpu.model 无效")
    for key in ("storage_total_bytes", "storage_free_bytes"):
        values[key] = parse_non_negative_uint64(data.get(key, 0), None)
        if values[key] is None:
            errors.append(f"{key} 无效")
    for source, target in (("processor", "processor_count"), ("core", "core_count")):
        if source not in cpu_data:
            errors.append(f"cpu.{source} 缺失")
            value = 0
        else:
            value = cpu_data[source]
        if source in cpu_data and not _is_non_negative_integer(value):
            errors.append(f"cpu.{source} 必须是非负整数")
        values[target] = value

    if "memory_total" not in data:
        errors.append("memory_total 缺失")
        memory_total = 0
    else:
        memory_total = data["memory_total"]
    if "memory_total" in data and not _is_non_negative_integer(memory_total):
        errors.append("memory_total 必须是非负整数")
    values["memory_total"] = memory_total

    boot_time = data.get("boot_time")
    if boot_time not in (None, ""):
        errors.extend(_validate_string(boot_time, "boot_time", 64))
    values["boot_time"] = boot_time or None

    disks = data.get("disks") if "disks" in data else None
    if disks is not None:
        errors.extend(_validate_disk_partitions(disks, "disks"))
        values["disks"] = tuple(disks) if isinstance(disks, list) else None
    else:
        values["disks"] = None

    profile = data.get("system_profile")
    if profile is not None:
        if not isinstance(profile, dict):
            errors.append("system_profile 必须是对象")
        else:
            errors.extend(_unknown_field_errors("system_profile", profile, _SYSTEM_PROFILE_FIELDS))
            for field_name in _SYSTEM_PROFILE_FIELDS - {"id_like", "capabilities", "elevated", "supports_sudo", "reboot_required", "windows_update_api_supported", "windows_update_wsus_managed"}:
                value = profile.get(field_name, "")
                if not isinstance(value, str) or len(value) > 256:
                    errors.append(f"system_profile.{field_name} 必须是长度不超过 256 的字符串")
            for field_name in ("id_like", "capabilities"):
                value = profile.get(field_name, [])
                if not isinstance(value, list) or len(value) > 64 or any(not isinstance(item, str) or len(item) > 128 for item in value):
                    errors.append(f"system_profile.{field_name} 必须是受限字符串数组")
            for field_name in ("elevated", "supports_sudo", "reboot_required", "windows_update_api_supported", "windows_update_wsus_managed"):
                if not isinstance(profile.get(field_name, False), bool):
                    errors.append(f"system_profile.{field_name} 必须是布尔值")
            values["system_profile"] = dict(profile)
    else:
        values["system_profile"] = None

    return NodeRefreshInfoPayload(**values), errors
