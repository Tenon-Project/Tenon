"""监控域数据访问。

历史时序走 TDengine（`apps.tdengine.query.TDengineQuery`），实时值走 Redis
缓存——这两者是不同性质的数据，不能混用：

原插件的 `get_monitoring_data` 只读 Redis 的当前值，然后把它同时填进
`current` / `average` / `max` / `min`，并给出一个只有 now 一个点的
`data` 数组。那种实现会让调用方（和 LLM）以为拿到了时间序列，实际只是
一个瞬时值重复四遍。这里改为：**要趋势就去 TDengine 查真实历史，要当前值
就明确只返回当前值。**
"""
from __future__ import annotations

import asyncio
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone as _timezone

from src.apps.agent.tools import node_data
from src.util.logger import Log


#: 支持的时间范围及对应时长。
TIME_RANGES: dict[str, timedelta] = {
    "1h": timedelta(hours=1),
    "6h": timedelta(hours=6),
    "24h": timedelta(hours=24),
    "7d": timedelta(days=7),
}

#: 单次查询返回的最大采样点数。趋势图不需要更细的粒度，限制它能避免
#: 一次请求把几万行拉进内存再塞给 LLM。
MAX_SERIES_POINTS = 200

#: 支持的指标及其在 TDengine 行里的字段名。
METRIC_FIELDS: dict[str, str] = {
    "cpu": "cpu_usage",
    "memory": "memory_used",
    "swap": "swap_used",
    "load1": "loadavg_1m",
    "load5": "loadavg_5m",
    "load15": "loadavg_15m",
}

#: 磁盘 IO 指标对应的读写字段。
DISK_IO_FIELDS: dict[str, tuple[str, str]] = {
    "disk": ("disk_io_read", "disk_io_write"),
}


def _run_async(coro):
    """在同步上下文里执行一个协程。

    工具 handler 由门控层放进线程池执行（`sync_to_async(thread_sensitive=
    False)`），那里的线程没有运行中的事件循环，因此 `asyncio.run` 可用。
    若将来调用方改成在事件循环里直接调，这里会抛 "already running loop"
    ——那种情况应改走 `execute_tool`，而不是给本函数加兜底。
    """
    return asyncio.run(coro)


def _downsample(rows: list[dict], limit: int = MAX_SERIES_POINTS) -> list[dict]:
    """把采样点均匀抽稀到上限以内。

    不做滑动平均：趋势图的用途是看形状，抽稀保留原始极值比平滑更能暴露
    尖刺。均匀取样是唯一不引入偏差的简单做法。

    Parameters
    ----------
    rows:
        原始行（已按时间升序）。
    limit:
        目标点数上限。

    Returns
    -------
    list[dict]
        抽稀后的行。
    """
    if len(rows) <= limit:
        return rows
    step = len(rows) / float(limit)
    return [rows[int(index * step)] for index in range(limit)]


@dataclass(frozen=True)
class SeriesResult:
    """一条时序查询结果。

    Attributes
    ----------
    node_uuid:
        节点 UUID。
    metric:
        指标名。
    time_range:
        时间范围。
    points:
        采样点，每项含 `timestamp` 与 `value`（或 `read`/`write`）。
    source:
        数据来源标记：`tdengine` / `unavailable`。
    message:
        不可用时的说明。
    """

    node_uuid: str
    metric: str
    time_range: str
    points: list[dict[str, object]]
    source: str
    message: str = ""

    def as_payload(self) -> dict[str, object]:
        """转成工具返回结构。

        Returns
        -------
        dict[str, object]
            含 `current` / `average` / `max` / `min` 的统计，均由真实采样点
            计算；无数据时为 None 而不是 0（0 会被误读为"负载为零"）。
        """
        values = [
            float(point["value"])
            for point in self.points
            if isinstance(point.get("value"), (int, float))
            and not isinstance(point.get("value"), bool)
        ]
        payload: dict[str, object] = {
            "node_uuid": self.node_uuid,
            "metric": self.metric,
            "time_range": self.time_range,
            "source": self.source,
            "data": self.points,
            "samples": len(self.points),
        }
        if values:
            payload.update({
                "current": values[-1],
                "average": round(sum(values) / len(values), 2),
                "max": max(values),
                "min": min(values),
            })
        else:
            payload.update({
                "current": None,
                "average": None,
                "max": None,
                "min": None,
            })
        if self.message:
            payload["message"] = self.message
        return payload


def query_metric(
    user,
    node_uuid: str,
    *,
    metric: str = "cpu",
    time_range: str = "1h",
) -> SeriesResult:
    """查询一个节点的历史指标。

    Parameters
    ----------
    user:
        最终用户；先校验节点可见性。
    node_uuid:
        节点 UUID。
    metric:
        指标名，见 `METRIC_FIELDS`。
    time_range:
        时间范围，见 `TIME_RANGES`。

    Returns
    -------
    SeriesResult
        时序结果；TDengine 不可用或没有数据时 `source=unavailable`。

    Raises
    ------
    PermissionError
        节点不在当前用户可见范围内。
    ValueError
        指标或时间范围不支持。
    """
    from src.apps.tdengine.query import TDengineQuery

    # 先做归属校验：先查数据再校验会让未授权用户可以靠耗时差异探测节点。
    node_data.get_node_detail(user, node_uuid)

    normalized_metric = str(metric or "cpu").strip().lower()
    normalized_range = str(time_range or "1h").strip().lower()
    if normalized_metric not in METRIC_FIELDS and normalized_metric not in DISK_IO_FIELDS:
        raise ValueError(
            f"不支持的指标 {normalized_metric}，可选："
            f"{', '.join(sorted(set(METRIC_FIELDS) | set(DISK_IO_FIELDS)))}"
        )
    if normalized_range not in TIME_RANGES:
        raise ValueError(
            f"不支持的时间范围 {normalized_range}，可选：{', '.join(TIME_RANGES)}"
        )

    end = datetime.now(_timezone.utc)
    start = end - TIME_RANGES[normalized_range]
    try:
        rows = _run_async(
            TDengineQuery.query_node_usage(
                node_uuid, start.isoformat(), end.isoformat(),
            )
        )
    except Exception as error:  # noqa: BLE001 - 时序库不可用要如实告知而不是崩
        Log.warning(f"[Agent] TDengine 查询失败 node={node_uuid}: {error}")
        return SeriesResult(
            node_uuid=str(node_uuid),
            metric=normalized_metric,
            time_range=normalized_range,
            points=[],
            source="unavailable",
            message="时序数据库不可用，无法读取历史数据",
        )

    points: list[dict[str, object]] = []
    for row in _downsample(list(rows or [])):
        timestamp = row.get("timestamp") or row.get("ts") or ""
        if normalized_metric in DISK_IO_FIELDS:
            read_field, write_field = DISK_IO_FIELDS[normalized_metric]
            points.append({
                "timestamp": str(timestamp),
                "read": row.get(read_field),
                "write": row.get(write_field),
            })
            continue
        points.append({
            "timestamp": str(timestamp),
            "value": row.get(METRIC_FIELDS[normalized_metric]),
        })

    return SeriesResult(
        node_uuid=str(node_uuid),
        metric=normalized_metric,
        time_range=normalized_range,
        points=points,
        source="tdengine" if points else "unavailable",
        message="" if points else "该时间范围内没有采集到数据",
    )


def current_usage(user, node_uuid: str) -> dict[str, object]:
    """读取节点的实时资源占用（Redis 缓存，非历史）。

    与 `query_metric` 的区别写进返回的 `source`：这里是 `redis_cache`，
    调用方（和 LLM）能明确知道它不是时间序列。

    Parameters
    ----------
    user:
        最终用户。
    node_uuid:
        节点 UUID。

    Returns
    -------
    dict[str, object]
        当前 CPU/内存/磁盘占用百分比。
    """
    detail = node_data.get_node_detail(user, node_uuid)
    return {
        "node_uuid": str(node_uuid),
        "cpu": detail["cpu_usage"],
        "memory": detail["memory_usage"],
        "disk": detail["disk_usage"],
        "online": detail["online"],
        "source": "redis_cache",
    }


__all__ = [
    "DISK_IO_FIELDS",
    "MAX_SERIES_POINTS",
    "METRIC_FIELDS",
    "SeriesResult",
    "TIME_RANGES",
    "current_usage",
    "query_metric",
]