"""节点性能历史查询参数解析。"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import timezone as datetime_timezone
from typing import Mapping

from src.util.datetime_utils import parse_datetime_as_aware


_PERFORMANCE_DEVICES = frozenset({"_all", "cpu", "memory", "disk_io", "network", "loadavg", "accelerator"})
_PERFORMANCE_QUERY_FIELDS = frozenset({"start_time", "end_time", "device"})


@dataclass(frozen=True)
class PerformanceRecordQuery:
    """解析后的节点性能历史查询参数。"""

    device: str
    start_time: str | None
    end_time: str | None


def _utc_iso8601(value: object) -> str | None:
    """把时间字符串解析为带时区的 UTC ISO8601；无法解析时返回 None。"""
    if not isinstance(value, str):
        return None
    parsed = parse_datetime_as_aware(value)
    if parsed is None:
        return None
    return parsed.astimezone(datetime_timezone.utc).isoformat()


def parse_performance_record_query(data: object) -> tuple[PerformanceRecordQuery | None, list[str]]:
    """解析性能历史查询参数，消除无偏移旧输入的时区歧义并拒绝未知字段。"""
    if not isinstance(data, Mapping):
        return None, ["性能查询 payload 必须是对象"]

    errors = [f"性能查询包含未知字段: {field}" for field in sorted(set(data) - _PERFORMANCE_QUERY_FIELDS)]
    device = data.get("device", "_all")
    if not isinstance(device, str) or device not in _PERFORMANCE_DEVICES:
        errors.append("性能查询设备类型非法")

    start_value = data.get("start_time")
    end_value = data.get("end_time")
    if (start_value is None) != (end_value is None):
        errors.append("性能查询必须同时提供 start_time 和 end_time")

    start_time = end_time = None
    if start_value is not None and end_value is not None:
        start_time = _utc_iso8601(start_value)
        end_time = _utc_iso8601(end_value)
        if start_time is None:
            errors.append("性能查询 start_time 格式非法")
        if end_time is None:
            errors.append("性能查询 end_time 格式非法")
        if start_time is not None and end_time is not None and start_time >= end_time:
            errors.append("性能查询 start_time 必须早于 end_time")

    if errors:
        return None, errors
    return PerformanceRecordQuery(device=device, start_time=start_time, end_time=end_time), []
