"""节点 GPU 健康报告：闭集校验、持久化与健康等级派生。

面板只信任 ``panel:gpu_health_collect_result`` 的结构化结果，所有字段都在
本模块内做闭集校验、长度与数值收敛；未声明的字段一律拒绝整份报告，避免
节点侧升版后悄悄写入未定义内容。
"""
from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import timedelta
from smtplib import (
    SMTPAuthenticationError,
    SMTPDataError,
    SMTPException,
    SMTPResponseException,
    SMTPServerDisconnected,
)

from django.db import IntegrityError, transaction
from django.db.models import Q
from django.utils import timezone

from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.core.contracts.node_commands import NodeChannelMessage
from src.apps.core.realtime.node_command_bus import default_node_command_bus
from src.apps.node_manager.models import (
    Node,
    NodeGpuHealthSnapshot,
    NodeInventorySnapshot,
    Node_BaseInfo,
    Node_Event,
)
from src.util.logger import Log

IDEMPOTENCY_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{7,95}$")

MAX_GPU_DEVICES = 32
MAX_NVLINK_PER_DEVICE = 32
MAX_TOPOLOGY_LINKS = 1024
MAX_TEXT_LENGTH = 128
MAX_REPORT_BYTES = 262144
MAX_RETAINED_SNAPSHOTS = 50
REQUIRED_PROTOCOL_VERSION = 26

# 健康等级，顺序即严重程度。
LEVEL_OK = "ok"
LEVEL_WARNING = "warning"
LEVEL_CRITICAL = "critical"
LEVEL_UNKNOWN = "unknown"

# 原因码：前端按码查 i18n，不在后端拼句子。
REASON_ECC_UNCORRECTED = "ecc_uncorrected"
REASON_ECC_CORRECTED_INCREASED = "ecc_corrected_increased"
REASON_RETIRED_PAGES = "retired_pages_pending"
REASON_REMAPPED_ROWS_FAILURE = "remapped_rows_failure"
REASON_NVLINK_DOWN = "nvlink_link_down"
REASON_THROTTLE_ACTIVE = "throttle_active"
REASON_TEMPERATURE_HIGH = "temperature_high"
REASON_POWER_NEAR_LIMIT = "power_near_limit"

# 派生阈值；与设置项的默认值保持一致。
DEFAULT_TEMPERATURE_C = 85
DEFAULT_POWER_NEAR_LIMIT_RATIO = 0.95

_ECC_FIELDS = ("corrected_volatile", "uncorrected_volatile", "corrected_aggregate", "uncorrected_aggregate")
_ECC_MODES = frozenset({"enabled", "disabled", "unsupported"})
_TOPOLOGY_KINDS = frozenset({
    "X", "SYS", "NODE", "PIX", "PXB", "PHB", "SOC",
})
_REPORT_FIELDS = frozenset({"supported", "source", "driver_version", "devices", "topology"})
_DEVICE_FIELDS = frozenset({
    "gpu_index", "gpu_uuid", "name", "pci_bus_id", "driver_version",
    "ecc_mode", "ecc", "retired_pages_pending", "remapped_rows_pending",
    "remapped_rows_failure", "temperature_c", "power_w", "power_limit_w",
    "clock_sm_mhz", "clock_mem_mhz", "clock_max_sm_mhz", "clock_max_mem_mhz",
    "pstate", "fan_percent", "utilization_percent", "memory_total_mib",
    "memory_used_mib", "throttle_reasons", "nvlink",
})
_DEVICE_TEXT_FIELDS = frozenset({"gpu_uuid", "name", "pci_bus_id", "driver_version", "pstate"})
# 旧版本节点（同为协议 26）仍会上报的字段：接受但不落库。
_DEVICE_DROPPED_FIELDS = frozenset({"serial"})
_DEVICE_NUMBER_FIELDS = frozenset({
    "temperature_c", "power_w", "power_limit_w", "clock_sm_mhz", "clock_mem_mhz",
    "clock_max_sm_mhz", "clock_max_mem_mhz", "fan_percent", "utilization_percent",
    "memory_total_mib", "memory_used_mib",
})
_DEVICE_INT_FIELDS = frozenset({"gpu_index", "remapped_rows_failure"})
_DEVICE_BOOL_FIELDS = frozenset({"retired_pages_pending", "remapped_rows_pending"})
_THROTTLE_REASONS = frozenset({
    "gpu_idle", "sw_power_cap", "hw_slowdown", "hw_thermal_slowdown",
    "hw_power_brake_slowdown", "sw_thermal_slowdown",
})
_NVLINK_FIELDS = frozenset({"supported", "links", "all_links_inactive"})
_NVLINK_LINK_FIELDS = frozenset({"link_id", "state", "speed_gbps", "remote_gpu_index"})
_TOPOLOGY_FIELDS = frozenset({"labels", "matrix", "links", "nic_links"})
_TOPOLOGY_LINK_FIELDS = frozenset({"source", "target", "kind", "link_count"})
_NIC_LINK_FIELDS = frozenset({"gpu", "nic", "kind"})


class GpuHealthCollectionError(Exception):
    """GPU 健康采集请求失败，携带稳定错误码与 HTTP 状态。"""

    def __init__(self, code: str, message: str, http_status: int = 400):
        super().__init__(message)
        self.code, self.message, self.http_status = code, message, http_status


def _bounded_text(value: object, maximum: int = MAX_TEXT_LENGTH) -> str | None:
    """收敛为定长文本；非字符串返回 ``None``。"""
    if not isinstance(value, str):
        return None
    return value.strip()[:maximum]


def _bounded_int(value: object, minimum: int, maximum: int) -> int | None:
    """收敛为区间整数；``bool`` 不算整数，避免 True 被当成 1。"""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if minimum <= value <= maximum else None


def _bounded_number(value: object, minimum: float, maximum: float) -> float | None:
    """收敛为区间数值。"""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    if number != number:  # NaN
        return None
    return number if minimum <= number <= maximum else None


def _normalize_ecc(value: object) -> dict[str, int]:
    """校验 ECC 计数器；未声明的键直接拒绝。"""
    if not isinstance(value, dict) or set(value) - set(_ECC_FIELDS):
        raise ValueError("ecc 字段非法")
    normalized: dict[str, int] = {}
    for field in _ECC_FIELDS:
        if field not in value:
            continue
        counter = _bounded_int(value[field], 0, 2**31 - 1)
        if counter is None:
            raise ValueError(f"ecc.{field} 非法")
        normalized[field] = counter
    return normalized


def _normalize_nvlink(value: object) -> dict[str, object]:
    """校验 NVLink 支持标记与逐链路状态。"""
    if not isinstance(value, dict) or set(value) - _NVLINK_FIELDS:
        raise ValueError("nvlink 字段非法")
    supported = value.get("supported")
    if not isinstance(supported, bool):
        raise ValueError("nvlink.supported 必须是布尔值")
    raw_links = value.get("links") or []
    if not isinstance(raw_links, list) or len(raw_links) > MAX_NVLINK_PER_DEVICE:
        raise ValueError("nvlink.links 非法")
    links: list[dict[str, object]] = []
    for index, item in enumerate(raw_links):
        if not isinstance(item, dict) or set(item) - _NVLINK_LINK_FIELDS:
            raise ValueError(f"nvlink.links[{index}] 字段非法")
        link_id = _bounded_int(item.get("link_id"), 0, MAX_NVLINK_PER_DEVICE)
        state = item.get("state")
        if link_id is None or state not in {"active", "inactive"}:
            raise ValueError(f"nvlink.links[{index}] 标识或状态非法")
        normalized_link: dict[str, object] = {"link_id": link_id, "state": state}
        if "speed_gbps" in item:
            speed = _bounded_number(item["speed_gbps"], 0, 10_000)
            if speed is None:
                raise ValueError(f"nvlink.links[{index}].speed_gbps 非法")
            normalized_link["speed_gbps"] = speed
        if "remote_gpu_index" in item:
            remote = _bounded_int(item["remote_gpu_index"], 0, MAX_GPU_DEVICES)
            if remote is None:
                raise ValueError(f"nvlink.links[{index}].remote_gpu_index 非法")
            normalized_link["remote_gpu_index"] = remote
        links.append(normalized_link)
    normalized: dict[str, object] = {"supported": supported, "links": links}
    if "all_links_inactive" in value:
        if not isinstance(value["all_links_inactive"], bool):
            raise ValueError("nvlink.all_links_inactive 必须是布尔值")
        normalized["all_links_inactive"] = value["all_links_inactive"]
    return normalized


def _normalize_device(raw: object, position: int) -> dict[str, object]:
    """校验单个加速器条目，返回收敛后的规范字典。"""
    if not isinstance(raw, dict):
        raise ValueError(f"devices[{position}] 必须是对象")
    # serial 是历史版本节点（协议 26 早期实现）上报的字段：已知但不再存储，
    # 剥离即可，不能因它拒绝整份报告——两种节点版本同属协议 26。
    unknown = set(raw) - _DEVICE_FIELDS - _DEVICE_DROPPED_FIELDS
    if unknown:
        raise ValueError(f"devices[{position}] 包含未知字段: {sorted(unknown)}")

    device: dict[str, object] = {}
    # 节点用 null 表示"驱动未提供该字段"（例如无风扇的 SXM 卡 fan.speed 恒为
    # [N/A]）。null 与"字段错类型"语义不同：前者应视为缺省并丢弃，否则所有
    # 数据中心卡都会因一个读不到的字段被整份拒绝。
    for field in _DEVICE_TEXT_FIELDS:
        if raw.get(field) is None:
            continue
        text = _bounded_text(raw[field])
        if text is None:
            raise ValueError(f"devices[{position}].{field} 必须是字符串")
        device[field] = text
    for field in _DEVICE_INT_FIELDS:
        if raw.get(field) is None:
            continue
        if field == "gpu_index":
            value = _bounded_int(raw[field], 0, MAX_GPU_DEVICES)
        else:
            value = _bounded_int(raw[field], 0, 2**31 - 1)
        if value is None:
            raise ValueError(f"devices[{position}].{field} 非法")
        device[field] = value
    for field in _DEVICE_NUMBER_FIELDS:
        if raw.get(field) is None:
            continue
        value = _bounded_number(raw[field], 0, 1_000_000)
        if value is None:
            raise ValueError(f"devices[{position}].{field} 非法")
        device[field] = value
    for field in _DEVICE_BOOL_FIELDS:
        if raw.get(field) is None:
            continue
        if not isinstance(raw[field], bool):
            raise ValueError(f"devices[{position}].{field} 必须是布尔值")
        device[field] = raw[field]

    if "gpu_index" not in device and "gpu_uuid" not in device:
        raise ValueError(f"devices[{position}] 缺少 gpu_index 与 gpu_uuid")
    if "gpu_uuid" not in device:
        device["gpu_uuid"] = f"index_{device['gpu_index']}"

    if "ecc_mode" in raw:
        # 归一化在节点侧完成；这里只做枚举校验，拒绝自由文本。
        if raw["ecc_mode"] not in _ECC_MODES:
            raise ValueError(f"devices[{position}].ecc_mode 非法")
        device["ecc_mode"] = raw["ecc_mode"]
    if "ecc" in raw:
        if raw.get("ecc_mode") == "unsupported":
            raise ValueError(f"devices[{position}] 不支持 ECC 时不得上报计数")
        device["ecc"] = _normalize_ecc(raw["ecc"])
    if "throttle_reasons" in raw:
        reasons = raw["throttle_reasons"]
        if not isinstance(reasons, list) or set(reasons) - _THROTTLE_REASONS:
            raise ValueError(f"devices[{position}].throttle_reasons 非法")
        device["throttle_reasons"] = list(reasons)
    if "nvlink" in raw:
        device["nvlink"] = _normalize_nvlink(raw["nvlink"])
    return device


def _normalize_topology(raw: object) -> dict[str, object] | None:
    """校验 GPU/NIC 亲和拓扑；无法解析时节点会传 ``None``。"""
    if raw is None:
        return None
    if not isinstance(raw, dict) or set(raw) - _TOPOLOGY_FIELDS:
        raise ValueError("topology 字段非法")
    labels = raw.get("labels")
    matrix = raw.get("matrix")
    if not isinstance(labels, list) or not isinstance(matrix, list):
        raise ValueError("topology.labels 与 topology.matrix 必须是数组")
    if len(labels) > MAX_GPU_DEVICES or len(matrix) != len(labels):
        raise ValueError("topology 矩阵维度与标签数量不一致")
    normalized_labels = [_bounded_text(label) or "" for label in labels]
    if any(not label for label in normalized_labels):
        raise ValueError("topology.labels 不得为空")
    normalized_matrix: list[list[str]] = []
    for row in matrix:
        if not isinstance(row, list) or len(row) != len(normalized_labels):
            raise ValueError("topology.matrix 行维度与标签数量不一致")
        normalized_matrix.append([_bounded_text(cell) or "" for cell in row])

    raw_links = raw.get("links") or []
    if not isinstance(raw_links, list) or len(raw_links) > MAX_TOPOLOGY_LINKS:
        raise ValueError("topology.links 非法")
    links: list[dict[str, object]] = []
    for index, item in enumerate(raw_links):
        if not isinstance(item, dict) or set(item) - _TOPOLOGY_LINK_FIELDS:
            raise ValueError(f"topology.links[{index}] 字段非法")
        source = _bounded_int(item.get("source"), 0, MAX_GPU_DEVICES)
        target = _bounded_int(item.get("target"), 0, MAX_GPU_DEVICES)
        kind = _bounded_text(item.get("kind"))
        if source is None or target is None or not kind:
            raise ValueError(f"topology.links[{index}] 非法")
        link: dict[str, object] = {"source": source, "target": target, "kind": kind}
        if "link_count" in item:
            count = _bounded_int(item["link_count"], 0, 64)
            if count is None:
                raise ValueError(f"topology.links[{index}].link_count 非法")
            link["link_count"] = count
        links.append(link)

    raw_nics = raw.get("nic_links") or []
    if not isinstance(raw_nics, list) or len(raw_nics) > MAX_TOPOLOGY_LINKS:
        raise ValueError("topology.nic_links 非法")
    nic_links: list[dict[str, object]] = []
    for index, item in enumerate(raw_nics):
        if not isinstance(item, dict) or set(item) - _NIC_LINK_FIELDS:
            raise ValueError(f"topology.nic_links[{index}] 字段非法")
        gpu = _bounded_int(item.get("gpu"), 0, MAX_GPU_DEVICES)
        nic = _bounded_text(item.get("nic"))
        kind = _bounded_text(item.get("kind"))
        if gpu is None or not nic or not kind:
            raise ValueError(f"topology.nic_links[{index}] 非法")
        nic_links.append({"gpu": gpu, "nic": nic, "kind": kind})

    return {
        "labels": normalized_labels,
        "matrix": normalized_matrix,
        "links": links,
        "nic_links": nic_links,
    }


def _normalize_report(result: object) -> tuple[dict[str, object] | None, str]:
    """闭集校验整份 GPU 健康报告。

    :return: ``(规范化报告, 失败原因)``；成功时原因为空串，失败时报告为
        ``None`` 并给出具体字段级原因——没有原因的拒绝无法排障。
    """
    def _reject(reason: str) -> tuple[None, str]:
        return None, reason

    if not isinstance(result, dict) or set(result) - _REPORT_FIELDS:
        unknown = sorted(set(result) - _REPORT_FIELDS) if isinstance(result, dict) else type(result).__name__
        return _reject(f"顶层字段非法或含未知键: {unknown}")
    if not isinstance(result.get("supported"), bool):
        return _reject("supported 必须是布尔值")
    supported = result["supported"]
    source = _bounded_text(result.get("source", ""))
    driver_version = _bounded_text(result.get("driver_version", ""))
    if source is None or driver_version is None:
        return _reject("source 或 driver_version 必须是字符串")

    raw_devices = result.get("devices") or []
    if not isinstance(raw_devices, list) or len(raw_devices) > MAX_GPU_DEVICES:
        return _reject("devices 必须是不超过上限的数组")
    if not supported and raw_devices:
        return _reject("supported=False 时不得携带设备条目")

    try:
        devices = [_normalize_device(item, position) for position, item in enumerate(raw_devices)]
        topology = _normalize_topology(result.get("topology"))
    except ValueError as exc:
        return _reject(str(exc))

    return {
        "supported": supported,
        "source": source,
        "driver_version": driver_version,
        "devices": devices,
        "topology": topology,
    }, ""


def _ecc_totals(device: dict[str, object]) -> tuple[int, int]:
    """返回 (可纠正合计, 不可纠正合计)；缺少 ECC 数据时返回 ``(0, 0)``。"""
    ecc = device.get("ecc")
    if not isinstance(ecc, dict):
        return 0, 0
    corrected = int(ecc.get("corrected_volatile", 0)) + int(ecc.get("corrected_aggregate", 0))
    uncorrected = int(ecc.get("uncorrected_volatile", 0)) + int(ecc.get("uncorrected_aggregate", 0))
    return corrected, uncorrected


def _reason_guard(enabled: dict[str, bool], reason: str) -> bool:
    """确认该原因对应的告警开关是否打开；未声明视为开启。"""
    return enabled.get(reason, True)


def _fabric_uses_nvlink(topology: dict[str, object] | None) -> bool:
    """判断这台机器的 GPU 互联是否真的使用 NVLink。

    依据是 ``nvidia-smi topo -m`` 解析出的链路口径：只有存在 ``NV<n>`` 链路
    才说明 fabric 依赖 NVLink。只用 PCIe 交换机（PHB/PXB/PIX）或跨 NUMA
    （SYS）互通的机器，驱动同样会把 NVLink 报成 inactive——那是正常状态。
    """
    if not isinstance(topology, dict):
        return False
    links = topology.get("links")
    if not isinstance(links, list):
        return False
    return any(
        isinstance(link, dict) and str(link.get("kind") or "").upper().startswith("NV")
        for link in links
    )


def derive_device_health(
    device: dict[str, object],
    previous: dict[str, object] | None = None,
    *,
    temperature_c: int = DEFAULT_TEMPERATURE_C,
    enabled_reasons: dict[str, bool] | None = None,
    topology: dict[str, object] | None = None,
) -> dict[str, object]:
    """派生单块 GPU 的健康等级与原因码。

    ``previous`` 是上一份快照中同一设备的条目，用于判断 ECC 计数是否增长——
    绝对计数在长跑卡上天然很高，只有“本次比上次多”才代表新发生的错误。

    :param device: 本次采集的设备条目
    :param previous: 上一份同设备条目，无历史时为 ``None``
    :param temperature_c: 高温阈值
    :param enabled_reasons: 原因码级开关；未列出的原因按开启处理
    :param topology: 本次采集的拓扑；用于判断 NVLink 是否为本机实际使用的互联
    :return: ``{"level": ..., "reasons": [...]}``
    """
    enabled = enabled_reasons or {}
    critical: list[str] = []
    warning: list[str] = []

    if "ecc" in device:
        corrected, uncorrected = _ecc_totals(device)
        if uncorrected > 0:
            # 存在不可纠正错误本身就是严重问题，与是否新增无关。
            if _reason_guard(enabled, REASON_ECC_UNCORRECTED):
                critical.append(REASON_ECC_UNCORRECTED)
        elif previous is not None:
            # 没有历史基线时不能把存量可纠正计数当成新错误：
            # 长跑卡上的累计值天然很高，误判会让首次采集就报 warning。
            previous_corrected, previous_uncorrected = _ecc_totals(previous)
            if uncorrected > previous_uncorrected and _reason_guard(enabled, REASON_ECC_UNCORRECTED):
                critical.append(REASON_ECC_UNCORRECTED)
            elif corrected > previous_corrected and _reason_guard(enabled, REASON_ECC_CORRECTED_INCREASED):
                warning.append(REASON_ECC_CORRECTED_INCREASED)

    if device.get("retired_pages_pending") is True and _reason_guard(enabled, REASON_RETIRED_PAGES):
        critical.append(REASON_RETIRED_PAGES)
    remapped_failure = device.get("remapped_rows_failure")
    if isinstance(remapped_failure, int) and remapped_failure > 0 and _reason_guard(enabled, REASON_REMAPPED_ROWS_FAILURE):
        critical.append(REASON_REMAPPED_ROWS_FAILURE)

    nvlink = device.get("nvlink")
    if isinstance(nvlink, dict) and nvlink.get("supported") is True:
        links = nvlink.get("links") or []
        # 只有"这台机器的 fabric 确实使用 NVLink"时，全断才算故障。
        # 判据是拓扑矩阵里存在 NV# 链路：V100-SXM2 靠 PHB/SYS 互通、根本没装
        # NVLink 桥时，驱动同样回 "all links are inActive"，那是正常状态，
        # 报警只会变成长期噪声。
        if nvlink.get("all_links_inactive") is True:
            if _fabric_uses_nvlink(topology) and _reason_guard(enabled, REASON_NVLINK_DOWN):
                critical.append(REASON_NVLINK_DOWN)
        elif isinstance(links, list) and any(
            isinstance(link, dict) and link.get("state") == "inactive" for link in links
        ):
            # 逐链路报出 inactive 说明这些链路本该工作，属于明确故障。
            if _reason_guard(enabled, REASON_NVLINK_DOWN):
                critical.append(REASON_NVLINK_DOWN)

    throttle_reasons = device.get("throttle_reasons")
    # gpu_idle 是空闲时的正常省电降频，不属于异常；把它计入会让所有空闲卡
    # 一旦开启降频告警就持续刷警告。它仍保留在展示数据里。
    actionable_throttles = [
        reason for reason in (throttle_reasons or [])
        if isinstance(reason, str) and reason and reason != "gpu_idle"
    ] if isinstance(throttle_reasons, list) else []
    if actionable_throttles and _reason_guard(enabled, REASON_THROTTLE_ACTIVE):
        warning.append(REASON_THROTTLE_ACTIVE)

    temperature = device.get("temperature_c")
    if isinstance(temperature, (int, float)) and temperature >= temperature_c:
        if _reason_guard(enabled, REASON_TEMPERATURE_HIGH):
            warning.append(REASON_TEMPERATURE_HIGH)

    power = device.get("power_w")
    limit = device.get("power_limit_w")
    if isinstance(power, (int, float)) and isinstance(limit, (int, float)) and limit > 0:
        if power / limit >= DEFAULT_POWER_NEAR_LIMIT_RATIO and _reason_guard(enabled, REASON_POWER_NEAR_LIMIT):
            warning.append(REASON_POWER_NEAR_LIMIT)

    if critical:
        return {"level": LEVEL_CRITICAL, "reasons": sorted(set(critical + warning))}
    if warning:
        return {"level": LEVEL_WARNING, "reasons": sorted(set(warning))}
    # “读不到”不等于“健康”：ECC 组整体查询失败时既无 ecc_mode 也无 ecc 计数，
    # 若直接判 ok，会把最需要关注的未知状态伪装成正常。
    if "ecc" not in device and device.get("ecc_mode") != "unsupported":
        return {"level": LEVEL_UNKNOWN, "reasons": []}
    if device.get("ecc_mode") == "unsupported" and not device.get("ecc"):
        return {"level": LEVEL_UNKNOWN, "reasons": []}
    # NVLink 一条链路都没读到：只有当这台机器的 fabric 确实使用 NVLink 时才是
    # "无法判断"；纯 PCIe/SYS 互联的机器本来就没有 NVLink 链路，属于正常。
    nvlink_state = device.get("nvlink")
    if (
        isinstance(nvlink_state, dict)
        and nvlink_state.get("supported") is True
        and _fabric_uses_nvlink(topology)
    ):
        if not isinstance(nvlink_state.get("links"), list) or not nvlink_state["links"]:
            return {"level": LEVEL_UNKNOWN, "reasons": []}
    return {"level": LEVEL_OK, "reasons": []}


def _previous_devices(snapshot: NodeGpuHealthSnapshot | None) -> dict[str, dict[str, object]]:
    """按加速器标识索引上一份快照的设备条目。"""
    if snapshot is None:
        return {}
    indexed: dict[str, dict[str, object]] = {}
    for device in snapshot.report.get("devices") or []:
        if not isinstance(device, dict):
            continue
        identifier = device.get("gpu_uuid") or f"index_{device.get('gpu_index')}"
        if isinstance(identifier, str):
            indexed[identifier] = device
    return indexed


def build_api_response(snapshot: NodeGpuHealthSnapshot, previous: NodeGpuHealthSnapshot | None = None) -> dict[str, object]:
    """把快照转换成接口响应，附带派生健康等级与相对上一份的 ECC 增量。

    阈值与原因开关取自与告警路径相同的设置：若这里用硬编码阈值，管理员调整
    温度阈值后会出现"面板标红但收不到告警"或"面板正常却收到告警"的分叉。
    """
    settings = gpu_alert_settings()
    previous_devices = _previous_devices(previous)
    devices: list[dict[str, object]] = []
    for device in snapshot.report.get("devices") or []:
        if not isinstance(device, dict):
            continue
        identifier = device.get("gpu_uuid") or f"index_{device.get('gpu_index')}"
        previous_device = previous_devices.get(str(identifier))
        health = derive_device_health(
            device, previous_device,
            temperature_c=int(settings["temperature_c"]),
            enabled_reasons=_enabled_reasons(settings),
            topology=snapshot.report.get("topology"),
        )
        corrected, uncorrected = _ecc_totals(device)
        previous_corrected, previous_uncorrected = _ecc_totals(previous_device or {})
        enriched = dict(device)
        enriched["health"] = health
        enriched["ecc_delta"] = {
            "corrected": max(0, corrected - previous_corrected) if previous_device else 0,
            "uncorrected": max(0, uncorrected - previous_uncorrected) if previous_device else 0,
            "comparable": previous_device is not None,
        }
        devices.append(enriched)
    return {
        "snapshot_id": str(snapshot.snapshot_id),
        "collected_at": snapshot.collected_at,
        "supported": bool(snapshot.report.get("supported")),
        "source": snapshot.report.get("source", ""),
        "driver_version": snapshot.report.get("driver_version", ""),
        "devices": devices,
        "topology": snapshot.report.get("topology"),
    }


def request_gpu_health(*, node, actor, request, idempotency_key: str) -> str:
    """向在线节点下发一次 GPU 健康采集请求并记录审计。

    :param node: 目标节点
    :param actor: 发起用户
    :param request: 原始请求，用于审计上下文
    :param idempotency_key: 调用方幂等键
    :return: 本次请求号
    :raises GpuHealthCollectionError: 参数非法、节点离线或协议不支持
    """
    if not IDEMPOTENCY_RE.fullmatch(idempotency_key):
        raise GpuHealthCollectionError("GPU_HEALTH_IDEMPOTENCY_KEY_INVALID", "GPU 健康采集幂等键非法")
    current_node = Node.objects.filter(uuid=node.uuid).first()
    if current_node is None:
        raise GpuHealthCollectionError("NODE_NOT_FOUND", "节点不存在", 404)
    if not Node_BaseInfo.objects.filter(node=current_node, online=True).exists():
        raise GpuHealthCollectionError("NODE_OFFLINE", "节点当前离线，无法采集 GPU 健康信息", 409)
    if current_node.protocol_version < REQUIRED_PROTOCOL_VERSION:
        raise GpuHealthCollectionError(
            "NODE_PROTOCOL_UNSUPPORTED", "节点 Agent 不支持 GPU 健康采集协议", 409,
        )
    request_id = str(uuid.uuid5(
        uuid.NAMESPACE_URL,
        f"node-gpu-health:{current_node.uuid}:{actor.pk}:{idempotency_key}",
    ))
    default_node_command_bus.send_channel_message_sync(NodeChannelMessage(
        node_uuid=str(current_node.uuid),
        event_type="send.message",
        action="node:gpu_health_collect",
        payload={"request_id": request_id},
        # 必须用 inline：runtime 会按 payload_key 再包一层，用 payload/data 都会
        # 让节点收到 {"payload": {...}} / {"data": {...}}，而节点解析器只接受
        # 扁平的 {request_id}，整条链路会静默失败。
        payload_key="inline",
        request_id=request_id,
    ))
    default_audit_publisher.write(
        action_id="node_manager.gpu_health_collected",
        actor=actor,
        request=request,
        node=current_node,
        target_type="node_gpu_health_collection",
        target_id=request_id,
        related_node_uuid=str(current_node.uuid),
        content="下发节点 GPU 健康采集",
        # 审计只记录请求号，不写入 GPU 序列号或 PCI 地址。
        payload={"request_id": request_id},
        idempotency_key=f"node-gpu-health:{current_node.uuid}:{request_id}:requested",
    )
    return request_id


def handle_gpu_health_result(node_uuid: str, data: dict) -> None:
    """持久化节点上报的 GPU 健康结果并投递告警评估。

    幂等由 ``request_id`` 唯一约束保证；内容相同则只纠正 ``is_current``
    而不新建快照，避免无 GPU 节点在自动采集周期里堆积重复行。
    """
    if not data.get("ok"):
        return
    try:
        request_id = uuid.UUID(str(data.get("request_id") or ""))
    except (TypeError, ValueError, AttributeError):
        return
    report, reject_reason = _normalize_report(data.get("result"))
    if report is None:
        # 必须带具体原因：字段级拒绝原因是对接节点版本差异的唯一线索。
        Log.warning(f"节点 {node_uuid} 上报的 GPU 健康报告校验失败，已丢弃: {reject_reason}")
        return
    encoded = json.dumps(report, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    if len(encoded) > MAX_REPORT_BYTES:
        Log.warning(f"节点 {node_uuid} 上报的 GPU 健康报告超过体积上限，已丢弃")
        return
    digest = hashlib.sha256(encoded.encode()).hexdigest()

    with transaction.atomic():
        if NodeGpuHealthSnapshot.objects.select_for_update().filter(
            node_id=node_uuid, request_id=request_id,
        ).exists():
            return
        current_snapshots = list(
            NodeGpuHealthSnapshot.objects.select_for_update()
            .filter(node_id=node_uuid, is_current=True)
            .order_by("-collected_at")
        )
        current = current_snapshots[0] if current_snapshots else None
        if current and current.content_sha256 == digest:
            NodeGpuHealthSnapshot.objects.filter(node_id=node_uuid, is_current=True).exclude(
                snapshot_id=current.snapshot_id,
            ).update(is_current=False)
            return
        snapshot = NodeGpuHealthSnapshot.objects.create(
            node_id=node_uuid, request_id=request_id, content_sha256=digest, report=report,
        )
        if current:
            NodeGpuHealthSnapshot.objects.filter(node_id=node_uuid, is_current=True).exclude(
                snapshot_id=snapshot.snapshot_id,
            ).update(is_current=False)
        _trim_snapshots(node_uuid)
        transaction.on_commit(lambda: _enqueue_alert_evaluation(str(snapshot.snapshot_id)), robust=True)


def _trim_snapshots(node_uuid: str) -> None:
    """只保留每个节点最新的若干份快照，避免历史无限增长。"""
    stale = list(
        NodeGpuHealthSnapshot.objects.filter(node_id=node_uuid)
        .order_by("-collected_at")
        .values_list("snapshot_id", flat=True)[MAX_RETAINED_SNAPSHOTS:]
    )
    if stale:
        NodeGpuHealthSnapshot.objects.filter(snapshot_id__in=stale).delete()


def _enqueue_alert_evaluation(snapshot_id: str) -> None:
    """把告警评估投递给 Worker；失败只记日志，不影响已提交的快照。"""
    from src.apps.workers.task_queue import TaskQueue

    try:
        TaskQueue.enqueue(
            queue="default",
            task_type="node.gpu_health.evaluate_alerts",
            payload={"snapshot_id": snapshot_id},
            idempotency_key=f"gpu-alert:{snapshot_id}",
        )
    except Exception as exc:
        Log.warning(f"GPU 告警评估入队失败: {type(exc).__name__}: {exc}")


def current_snapshot(node) -> NodeGpuHealthSnapshot | None:
    """返回节点当前有效的 GPU 健康快照。"""
    return NodeGpuHealthSnapshot.objects.filter(node=node, is_current=True).first()


def previous_snapshot(node, snapshot: NodeGpuHealthSnapshot) -> NodeGpuHealthSnapshot | None:
    """返回紧邻指定快照之前的一份快照，用于计算增量。"""
    return (
        NodeGpuHealthSnapshot.objects.filter(node=node, collected_at__lt=snapshot.collected_at)
        .order_by("-collected_at")
        .first()
    )


def inventory_gpu_devices(node) -> list[dict[str, object]]:
    """从资产清单快照中取出 GPU 条目，供健康面板在无健康快照时降级展示。"""
    snapshot = NodeInventorySnapshot.objects.filter(node=node, is_current=True).first()
    if snapshot is None:
        return []
    gpus = snapshot.inventory.get("gpus")
    if not isinstance(gpus, list):
        return []
    return [item for item in gpus if isinstance(item, dict)]


def now_timestamp():
    """当前时间，便于测试替换。"""
    return timezone.now()


def _device_identifier(device: dict[str, object]) -> str:
    """返回设备的稳定标识；缺少 UUID 时回退到索引。"""
    identifier = device.get("gpu_uuid")
    if isinstance(identifier, str) and identifier:
        return identifier
    return f"index_{device.get('gpu_index')}"


def _device_label(device: dict[str, object]) -> str:
    """返回用于通知文案的设备名，缺失时退化为标识。"""
    name = device.get("name")
    if isinstance(name, str) and name:
        return name
    return _device_identifier(device)


def _state_fingerprint(level: str, reasons: list[str]) -> str:
    """状态指纹：只有等级或原因集合变化才需要写事件与阶段。"""
    payload = json.dumps({"level": level, "reasons": sorted(reasons)}, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode()).hexdigest()


def _deliver(message_body) -> bool:
    """投递一条消息并返回是否真的送达。

    不能直接用 ``send_email`` 的返回值：它只在异常时返回 False，而"没有
    可用通道"和"解析不出收件人"这两种最常见的失败都是 ``send()`` 的正常
    ``return None``，``send_email`` 仍会返回 True。若据此记冷却基准，未配置
    通知渠道的环境里告警会被记成已发送，此后长期静默。

    异常仍按 SMTP 错误类型写入系统日志，保留"认证失败/端口错误/数据错误"
    的可区分性——这是排查通知渠道配置问题的主要依据。
    """
    from src.apps.message.utils.message_util import send, send_err_handle

    try:
        return bool(send(message_body))
    except SMTPAuthenticationError:
        send_err_handle("GPU 告警邮件认证失败，请检查邮件服务用户名与密码")
    except SMTPDataError as exc:
        send_err_handle(f"GPU 告警邮件数据错误，发件人请使用合法 ASCII 文字: {exc}")
    except SMTPServerDisconnected as exc:
        send_err_handle(f"GPU 告警邮件连接错误，请尝试使用 SSL 连接: {exc}")
    except SMTPResponseException as exc:
        send_err_handle(f"GPU 告警邮件服务返回错误码 {exc.smtp_code}: {exc.smtp_error}")
    except SMTPException as exc:
        send_err_handle(f"GPU 告警邮件发送失败，请检查配置: {exc}")
    except TimeoutError as exc:
        send_err_handle(f"GPU 告警邮件端口错误，请检查配置: {exc}")
    except Exception as exc:
        Log.warning(f"GPU 告警投递失败: {type(exc).__name__}: {exc}")
    return False


def _notify_position(node, title: str, content: str, *, allow_fallback: bool = True) -> bool:
    """把 GPU 告警投递给通知通道，返回是否至少投递了一个通道。

    优先按节点主组路由，组内取组长与当前值班成员；节点没有主组时，若
    ``allow_fallback`` 打开则回退到持有节点资产查看权限的用户，避免无人值守
    的孤立节点告警静默丢失。管理员可以关闭该回退以避免广播面过大。
    """
    from src.apps.message.models import MessageBody

    from src.apps.group.manager.models import NodeGroupMembership

    membership = (
        NodeGroupMembership.objects.filter(node=node, primary=True)
        .select_related("group")
        .first()
    )
    if membership is not None:
        return _deliver(MessageBody(title=title, content=content, node_groups=membership.group))

    if not allow_fallback:
        Log.warning(f"节点 {node.uuid} 无主节点组且已关闭回退通知，GPU 告警未发送")
        return False

    fallback_users = _fallback_notification_users()
    if not fallback_users:
        Log.warning(f"节点 {node.uuid} 无主节点组且无可回退的资产管理员，GPU 告警未通知")
        return False
    return _deliver(MessageBody(title=title, content=content, recipient=fallback_users))


def _fallback_notification_users():
    """返回持有节点资产查看权限的用户集合，供无主组节点的告警兜底。"""
    from src.apps.user_manager.models import User

    try:
        from src.apps.core.authz.service import default_authorization_service as authz

        candidates = User.objects.filter(disable=False)
        recipients = [user for user in candidates if authz.check_user_permission(user, "node.inventory.read")]
    except Exception as exc:
        Log.warning(f"解析 GPU 告警兜底收件人失败: {type(exc).__name__}: {exc}")
        return User.objects.none()
    return recipients


def _gpu_alert_content(node, device: dict[str, object], health: dict[str, object], event_time) -> str:
    """组装 GPU 告警通知正文；不写入序列号或 PCI 地址。"""
    reasons = "、".join(health.get("reasons") or []) or "未知"
    lines = [
        f"节点：{node.name}",
        f"设备：{_device_label(device)}",
        f"等级：{health.get('level')}",
        f"原因：{reasons}",
    ]
    temperature = device.get("temperature_c")
    if isinstance(temperature, (int, float)):
        lines.append(f"温度：{temperature}℃")
    return "<br>".join(lines + [f"时间：{event_time}"])


def _enabled_reasons(settings: dict[str, object]) -> dict[str, bool]:
    """把设置开关映射为原因码级开关，供派生与展示共用同一份判定。

    未在设置里提供独立开关的原因（高温、功耗）不参与映射，由
    ``_reason_guard`` 的默认值保持开启——不能用全局 ``enable`` 代替，
    否则关闭"发送通知"会让面板把真实问题显示成正常。
    """
    return {
        REASON_ECC_UNCORRECTED: bool(settings["ecc_uncorrected_enable"]),
        REASON_ECC_CORRECTED_INCREASED: bool(settings["ecc_corrected_delta_enable"]),
        REASON_RETIRED_PAGES: bool(settings["retired_pages_enable"]),
        REASON_REMAPPED_ROWS_FAILURE: bool(settings["retired_pages_enable"]),
        REASON_NVLINK_DOWN: bool(settings["nvlink_down_enable"]),
        REASON_THROTTLE_ACTIVE: bool(settings["throttle_enable"]),
    }


def evaluate_gpu_alerts(snapshot_id: str) -> dict[str, object]:
    """按快照评估 GPU 告警状态机，必要时创建/关闭事件并发送通知。

    与既有 CPU/内存告警的差异在于状态全部落库：

    * 事件关闭不再依赖“是否已通知”（原实现用 ``alerted`` 门控，无节点组
      的节点事件永远无法关闭）。
    * 恢复时清空事件引用，下一轮异常会新建事件，阶段记录继续生效。
    * 指纹未变化时完全不写事件与阶段，避免随采集周期刷屏。
    """
    from src.apps.node_manager.models import NodeGpuAlertState
    from src.apps.node_manager.utils.nodeEventUtil import createEvent, createPhase, stopEvent

    from asgiref.sync import async_to_sync

    # nodeEventUtil 的事件写入是异步函数，而本评估运行在同步 Worker 中。
    create_event_sync = async_to_sync(createEvent)
    create_phase_sync = async_to_sync(createPhase)
    stop_event_sync = async_to_sync(stopEvent)

    snapshot = NodeGpuHealthSnapshot.objects.select_related("node").filter(snapshot_id=snapshot_id).first()
    if snapshot is None:
        return {"status": "skipped", "reason": "snapshot_missing"}

    node = snapshot.node
    previous_devices = _previous_devices(previous_snapshot(node, snapshot))
    settings = gpu_alert_settings()
    if not settings["enable"]:
        return {"status": "skipped", "reason": "disabled"}

    enabled_reasons = _enabled_reasons(settings)
    cooldown = timedelta(minutes=settings["notify_cooldown_minutes"])
    now = now_timestamp()

    raised = 0
    recovered = 0
    notified = 0
    for device in snapshot.report.get("devices") or []:
        if not isinstance(device, dict):
            continue
        identifier = _device_identifier(device)
        previous_device = previous_devices.get(identifier)
        health = derive_device_health(
            device, previous_device,
            temperature_c=settings["temperature_c"],
            enabled_reasons=enabled_reasons,
            topology=snapshot.report.get("topology"),
        )
        level = str(health["level"])
        reasons = [str(reason) for reason in health["reasons"]]
        fingerprint = _state_fingerprint(level, reasons)

        # 事务内只做状态判定与落库；事件写入、阶段记录与通知全部在提交后执行。
        # SMTP 与 WebSocket 属外部副作用，放进事务会在回滚时造成"已发信但
        # 状态丢失"的重复告警，也会让事务长时间持有行锁。
        #
        # 幂等前提：告警状态本身不做"已处理"标记，事件创建以 event_id 是否
        # 为空为条件、事件关闭以是否仍持有 event 为条件。因此任一步失败后
        # 下次评估会重新尝试，不会被已提交的指纹挡住。
        is_alert = level in {LEVEL_WARNING, LEVEL_CRITICAL}
        should_notify = False
        previous_event = None
        state = None
        with transaction.atomic():
            state = _lock_alert_state(node, identifier)
            changed = state.fingerprint != fingerprint
            # 先固定事务前的状态：save() 会就地改写同一实例，提交后判断必须
            # 依赖快照而不是被覆盖的字段。
            previous_event = state.event
            if is_alert:
                # 通知判定不受指纹门控：告警持续存在时冷却到期仍应复述一次，
                # 否则 notify_cooldown_minutes 形同虚设。
                escalated = level == LEVEL_CRITICAL and state.notified_level != LEVEL_CRITICAL
                cooldown_elapsed = (
                    state.last_notified_at is None or now - state.last_notified_at >= cooldown
                )
                should_notify = escalated or cooldown_elapsed
            state.level = level
            state.reasons = reasons
            state.fingerprint = fingerprint
            # unknown 的计时必须基于"进入 unknown 的时刻"，不能用 auto_now 的
            # last_evaluated_at——后者每轮评估都刷新，持续上报的设备永远不会被
            # 清理，与需要清理的目标恰好相反。放在行锁事务内写，避免锁外的
            # 清零覆盖并发刚写入的计时。
            if level == LEVEL_UNKNOWN:
                if state.unknown_since is None:
                    state.unknown_since = now
            else:
                state.unknown_since = None
            # 只写本次判定涉及的字段：全行 UPDATE 会把锁外 update() 写入的
            # event / last_notified_at / notified_level 按旧值覆盖回去，
            # 并发评估时会产生重复事件或让已关闭事件复活。
            state.save(update_fields=[
                "level", "reasons", "fingerprint", "unknown_since", "last_evaluated_at",
            ])

        if is_alert:
            if previous_event is None:
                # 事件创建与引用回写必须在同一 savepoint 内：否则创建成功而
                # 回写失败会留下没有任何状态指向的孤儿事件，expire 也扫不到。
                claimed = False
                created = None
                try:
                    with transaction.atomic():
                        created = create_event_sync(
                            node,
                            f"{_device_label(device)} GPU 健康异常",
                            f"等级：{level}；原因：{'、'.join(reasons) or '未知'}",
                            "Critical" if level == LEVEL_CRITICAL else "Warning",
                        )
                        # 条件回写：另一个并发评估可能已抢先写入事件引用。
                        claimed = NodeGpuAlertState.objects.filter(
                            pk=state.pk, event__isnull=True,
                        ).update(event=created, first_seen_at=now)
                        previous_event = created if claimed else None
                    if claimed:
                        raised += 1
                except Exception as exc:
                    # 整体回滚：下一次评估仍会看到 event 为空并重新创建。
                    Log.warning(f"GPU 告警事件创建失败，将重试: {type(exc).__name__}: {exc}")
                    previous_event = None
                if not claimed and created is not None:
                    # 认领失败：并发方已经在发通知，这里必须放弃自己建的事件，
                    # 否则会留下孤儿事件并让一次告警变成两条通知。关闭本身
                    # 失败也不能让异常继续外溢，否则会掩盖"已认领失败"的事实。
                    try:
                        stop_event_sync(created)
                    except Exception as exc:
                        Log.warning(f"放弃重复 GPU 告警事件失败: {type(exc).__name__}: {exc}")
                    continue
            elif changed:
                create_phase_sync(previous_event, f"等级变化：{level}", "、".join(reasons))
            if should_notify and _notify_position(
                node,
                f"节点：{node.name} GPU 告警触发！",
                _gpu_alert_content(node, device, health, now),
                allow_fallback=bool(settings["notify_fallback_enabled"]),
            ):
                # 只有真正投递成功才记冷却基准，否则 SMTP 抖动或未配置通道
                # 都会让该告警在状态变化前永久静默。
                NodeGpuAlertState.objects.filter(pk=state.pk).update(
                    last_notified_at=now, notified_level=level,
                )
                notified += 1
        elif level == LEVEL_OK and previous_event is not None:
            # 只有确认恢复正常才关闭事件。unknown 表示"读不到"，此时既不能
            # 判为健康，也不能误发"已恢复正常"。
            stop_event_sync(previous_event)
            NodeGpuAlertState.objects.filter(pk=state.pk).update(
                event=None, first_seen_at=None,
            )
            recovered += 1
            if state.notified_level:
                if _notify_position(
                    node,
                    f"节点：{node.name} GPU 告警结束！",
                    f"节点：{node.name}<br>设备：{_device_label(device)}<br>已恢复正常<br>时间：{now}",
                    allow_fallback=bool(settings["notify_fallback_enabled"]),
                ):
                    NodeGpuAlertState.objects.filter(pk=state.pk).update(notified_level="")
                    notified += 1

    return {
        "status": "evaluated",
        "snapshot_id": str(snapshot.snapshot_id),
        "raised": raised,
        "recovered": recovered,
        "notified": notified,
    }


def _lock_alert_state(node, accelerator_id: str):
    """获取设备告警状态并加行锁，并发安全地完成首次创建。

    ``select_for_update().get_or_create()`` 对新行没有锁，两个 Worker 会同时
    走 INSERT 撞唯一约束。这里改为先抢锁查询，缺失时创建并吞掉并发插入。
    """
    from src.apps.node_manager.models import NodeGpuAlertState

    existing = NodeGpuAlertState.objects.select_for_update().filter(
        node=node, accelerator_id=accelerator_id,
    ).first()
    if existing is not None:
        return existing
    try:
        # 必须包在 savepoint 里：外层已有事务时，IntegrityError 会让整个事务
        # 变成不可用状态，后续查询直接抛 TransactionManagementError。
        with transaction.atomic():
            return NodeGpuAlertState.objects.create(
                node=node, accelerator_id=accelerator_id,
                level=LEVEL_OK, reasons=[], fingerprint="",
            )
    except IntegrityError:
        # 另一个 Worker 抢先创建，savepoint 已回滚，重新加锁读取即可继续。
        return NodeGpuAlertState.objects.select_for_update().get(
            node=node, accelerator_id=accelerator_id,
        )


def gpu_alert_settings() -> dict[str, object]:
    """读取 GPU 告警全局设置，缺省值保证功能在未配置时也可用。"""
    defaults: dict[str, object] = {
        "enable": True,
        "collect_interval_minutes": 30,
        "ecc_uncorrected_enable": True,
        "ecc_corrected_delta_enable": True,
        "retired_pages_enable": True,
        "nvlink_down_enable": True,
        "throttle_enable": False,
        "temperature_c": DEFAULT_TEMPERATURE_C,
        "notify_cooldown_minutes": 60,
        "notify_fallback_enabled": True,
    }
    try:
        from django.apps import apps

        section = apps.get_app_config("setting").get_config().gpu_alert
    except (AttributeError, LookupError) as exc:
        # 只吞配置段缺失；其他异常（类型转换、配置损坏）必须暴露出来，
        # 否则管理员改了设置却"毫无效果"时日志里一个字都没有。
        Log.warning(f"GPU 告警设置不可用，使用默认值: {type(exc).__name__}: {exc}")
        return defaults
    # 直接属性访问而非反射：设置段字段由 Config 声明固定，缺字段属配置缺陷。
    defaults.update({
        "enable": bool(section.enable),
        "collect_interval_minutes": int(section.collect_interval_minutes),
        "ecc_uncorrected_enable": bool(section.ecc_uncorrected_enable),
        "ecc_corrected_delta_enable": bool(section.ecc_corrected_delta_enable),
        "retired_pages_enable": bool(section.retired_pages_enable),
        "nvlink_down_enable": bool(section.nvlink_down_enable),
        "throttle_enable": bool(section.throttle_enable),
        "temperature_c": int(section.temperature_c),
        "notify_cooldown_minutes": int(section.notify_cooldown_minutes),
        "notify_fallback_enabled": bool(section.notify_fallback_enabled),
    })
    return defaults


def dispatch_gpu_health_collection(limit: int = 200) -> dict[str, object]:
    """为在线且协议达标的节点批量下发 GPU 健康采集。

    只下发请求，不等结果：节点回传后由 WebSocket 处理器落库并触发告警评估。
    单节点下发失败不影响其余节点。

    :param limit: 单轮最多下发的节点数，避免一次扫描过大
    :return: 下发与跳过的节点数
    """
    settings = gpu_alert_settings()
    if not settings["enable"]:
        return {"status": "disabled", "dispatched": 0, "skipped": 0}
    if int(settings["collect_interval_minutes"]) <= 0:
        return {"status": "manual_only", "dispatched": 0, "skipped": 0}

    candidates = (
        Node_BaseInfo.objects.filter(online=True, node__protocol_version__gte=REQUIRED_PROTOCOL_VERSION)
        .select_related("node")
        .order_by("node_id")[:limit]
    )
    dispatched = 0
    skipped = 0
    for base_info in candidates:
        node = base_info.node
        try:
            request_id = str(uuid.uuid4())
            default_node_command_bus.send_channel_message_sync(NodeChannelMessage(
                node_uuid=str(node.uuid),
                event_type="send.message",
                action="node:gpu_health_collect",
                payload={"request_id": request_id},
                payload_key="inline",
                request_id=request_id,
            ))
            dispatched += 1
        except Exception as exc:
            skipped += 1
            Log.warning(f"节点 {node.uuid} GPU 健康采集下发失败: {type(exc).__name__}: {exc}")
    return {"status": "dispatched", "dispatched": dispatched, "skipped": skipped}


def expire_stale_gpu_alerts(
    max_idle: timedelta = timedelta(hours=24),
    unknown_idle: timedelta = timedelta(hours=2),
) -> dict[str, int]:
    """关闭长期未再评估、或长期停留在无法判断的 GPU 告警事件。

    节点离线后不会再有新快照，若不清理会让事件永久处于打开状态，污染
    活跃告警统计——这正是既有 CPU 告警实现存在的问题。

    ``unknown`` 需要单独的较短窗口：不支持 ECC 的消费级卡在温度回落后会
    恒定停在 unknown，若沿用 24h 窗口，一次过热告警会让事件长时间滞留。
    """
    from src.apps.node_manager.models import NodeGpuAlertState
    from src.apps.node_manager.utils.nodeEventUtil import createPhase, stopEvent

    from asgiref.sync import async_to_sync

    stop_event_sync = async_to_sync(stopEvent)
    create_phase_sync = async_to_sync(createPhase)
    now = now_timestamp()
    cutoff = now - max_idle
    unknown_cutoff = now - unknown_idle
    closed = 0
    # 用 compare-and-set 而不是 select_for_update：后者配合 select_related
    # 会对可空外连接加锁，PostgreSQL 直接拒绝（FOR UPDATE cannot be applied
    # to the nullable side of an outer join），而 SQLite 会静默忽略，导致
    # 这个错误在开发环境无法暴露。条件更新的语义在三种后端完全一致。
    candidates = list(
        NodeGpuAlertState.objects.filter(
            Q(last_evaluated_at__lt=cutoff)
            | (Q(level=LEVEL_UNKNOWN) & Q(unknown_since__lt=unknown_cutoff))
        ).exclude(level=LEVEL_OK).values_list(
            "pk", "event_id", "level", "last_evaluated_at", "unknown_since",
        )[:200]
    )
    for state_pk, event_id, level, last_evaluated_at, unknown_since in candidates:
        # 只在候选值仍成立时认领：并发评估刷新后 CAS 不命中，直接跳过。
        condition = Q(pk=state_pk, level=level, last_evaluated_at=last_evaluated_at)
        claimed = NodeGpuAlertState.objects.filter(condition).update(
            event=None, level=LEVEL_OK, reasons=[], fingerprint="",
            first_seen_at=None, notified_level="", unknown_since=None,
        )
        if not claimed:
            continue
        if event_id is not None:
            reason = (
                "GPU 健康数据无法读取，自动关闭告警事件"
                if level == LEVEL_UNKNOWN
                else "告警长期未再评估，自动关闭告警事件"
            )
            detail = (
                f"超过 {int(unknown_idle.total_seconds() // 3600)} 小时未恢复可读状态"
                if level == LEVEL_UNKNOWN
                else f"超过 {int(max_idle.total_seconds() // 3600)} 小时未再评估"
            )
            # 写阶段说明关闭原因：不发恢复通知（读不到不是恢复），但事件详情
            # 必须能区分"真恢复"与"被清理"。阶段写入失败不影响关闭本身。
            try:
                event = Node_Event.objects.filter(pk=event_id).first()
                if event is not None:
                    create_phase_sync(event, reason, detail)
                    stop_event_sync(event)
            except Exception as exc:
                Log.warning(f"GPU 告警过期关闭失败: {type(exc).__name__}: {exc}")
            closed += 1
    return {"closed": closed}