from __future__ import annotations

from dataclasses import dataclass
from datetime import timezone as datetime_timezone
from typing import Mapping

from django.utils import timezone

from src.apps.tdengine.query import TDengineQuery
from src.util.datetime_utils import parse_datetime_as_aware
from src.util.logger import Log


_PERFORMANCE_DEVICES = frozenset({"_all", "cpu", "memory", "disk_io", "network", "loadavg", "accelerator"})
_PERFORMANCE_QUERY_FIELDS = frozenset({"start_time", "end_time", "device"})


@dataclass(frozen=True)
class PerformanceRecordQuery:
    device: str
    start_time: str | None
    end_time: str | None


def _utc_iso8601(value: object) -> str | None:
    if not isinstance(value, str):
        return None
    parsed = parse_datetime_as_aware(value)
    if parsed is None:
        return None
    return parsed.astimezone(datetime_timezone.utc).isoformat()


def parse_performance_record_query(data: object) -> tuple[PerformanceRecordQuery | None, list[str]]:
    """解析浏览器侧性能查询，消除无偏移旧输入的时区歧义。"""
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


async def get_performance_record(consumer, data):
    query, errors = parse_performance_record_query(data)
    if errors or query is None:
        Log.warning(f"节点性能查询参数非法: {errors[:3]}")
        return
    if query.start_time and query.end_time:
        await load_performance_record(consumer, query.start_time, query.end_time, query.device)


async def load_performance_record_action(consumer, data):
    """WebSocket action 适配器，默认查询最近一天。"""
    query, errors = parse_performance_record_query(data)
    if errors or query is None:
        Log.warning(f"节点性能查询参数非法: {errors[:3]}")
        return
    if query.start_time and query.end_time:
        await load_performance_record(consumer, query.start_time, query.end_time, query.device)
        return

    now = timezone.now().astimezone(datetime_timezone.utc)
    await load_performance_record(
        consumer,
        (now - timezone.timedelta(days=1)).isoformat(),
        now.isoformat(),
        query.device,
    )


async def load_performance_record(consumer, start_time: str, end_time: str, device: str = "_all"):
    node_base_info = consumer._node_control__node_base_info
    try:
        records = await TDengineQuery.query_performance_record(
            node_uuid=str(consumer._node_control__node_uuid),
            start_time=start_time,
            end_time=end_time,
            device=device,
            processor_count=node_base_info.processor_count if node_base_info else 0,
            memory_total=node_base_info.memory_total if node_base_info else 0,
        )
    except Exception as exc:
        Log.error(f"查询TDengine性能记录失败: {exc}")
        records = []
    await consumer.send_action("performance_record:show", {
        "device": device,
        "start_time": start_time,
        "end_time": end_time,
        "usage_data": records,
    })


PERFORMANCE_ACTIONS = {
    "performance_record:get": get_performance_record,
    "performance_record:load": load_performance_record_action,
}
