"""TDengine 降级表的写入与查询服务。

所有方法保持与 TDengine 查询行一致的输出形状（``ts`` 为毫秒 int，
``query_node_usage`` 额外附 ``timestamp`` 字符串），使 ``TDengineQuery``
门面可以透明分流、调用方零改动。写入为幂等 upsert（同
``(node_uuid, ts[, 维度键])`` 覆盖），回迁重放安全。
"""

from __future__ import annotations

import json
import math
from time import monotonic
from collections.abc import Iterator
from datetime import datetime, timedelta, timezone as datetime_timezone
from typing import Iterable

from django.core.serializers.json import DjangoJSONEncoder
from django.db import connections, transaction
from django.db import models as django_models
from django.db.models import Q, QuerySet
from django.forms.models import model_to_dict

from src.apps.tdengine.models import (
    TelemetryAcceleratorProcess,
    TelemetryAcceleratorUsage,
    TelemetryCpuCoreUsage,
    TelemetryNetworkUsage,
    TelemetryNodeDiskHealth,
    TelemetryNodeUsage,
    TelemetryPluginMetric,
)
from src.util.datetime_utils import datetime_to_unix_milliseconds


def iter_batched(iterable: Iterable, size: int) -> Iterator[tuple]:
    """按固定大小分批产出元组（``itertools.batched`` 的 3.11 兼容实现）。

    生产镜像基线是 python:3.11（pyproject ``requires-python >=3.11``），
    ``itertools.batched`` 直到 3.12 才引入；直接导入会让 worker /
    scheduler 在 3.11 容器内 ImportError 无法启动。语义与标准库一致：
    最后一批允许短于 ``size``。本模块与 ``recovery`` 共用。

    Args:
        iterable: 待分批迭代的对象。
        size: 每批最大元素数量。

    Yields:
        长度不超过 ``size`` 的元素元组。
    """
    batch: list = []
    for item in iterable:
        batch.append(item)
        if len(batch) >= size:
            yield tuple(batch)
            batch = []
    if batch:
        yield tuple(batch)


_TELEMETRY_MODELS = {
    'st_node_usage': TelemetryNodeUsage,
    'st_node_cpu_core': TelemetryCpuCoreUsage,
    'st_node_network': TelemetryNetworkUsage,
    'st_node_accelerator': TelemetryAcceleratorUsage,
    'st_node_accelerator_process': TelemetryAcceleratorProcess,
    'st_plugin_metric': TelemetryPluginMetric,
}
# Cap materialized rows at the database boundary; never return a truncated
# history as if it were complete.
MAX_FALLBACK_QUERY_ROWS = 100_000


class TelemetryFallbackLimitExceeded(RuntimeError):
    """The history window exceeds the bounded fallback query budget."""


def _bounded_rows(queryset):
    """Bound query rows and PostgreSQL execution time without changing session defaults."""
    alias = queryset.db
    connection = connections[alias]
    deadline = monotonic() + 2.0

    def read():
        for index, row in enumerate(queryset[:MAX_FALLBACK_QUERY_ROWS + 1].iterator(chunk_size=2000)):
            if index == MAX_FALLBACK_QUERY_ROWS or monotonic() >= deadline:
                raise TelemetryFallbackLimitExceeded("历史遥测范围过大，请缩小查询时间或节点范围")
            yield row

    if connection.vendor != "postgresql":
        yield from read()
        return
    with transaction.atomic(using=alias):
        with connection.cursor() as cursor:
            cursor.execute("SELECT setting::integer FROM pg_settings WHERE name = 'statement_timeout'")
            previous = cursor.fetchone()[0]
            budget = min(previous, 2000) if previous else 2000
            cursor.execute("SELECT set_config('statement_timeout', %s, true)", [str(budget)])
        # On failure the enclosing atomic block restores the prior setting by
        # rolling back its own transaction or savepoint.
        yield from read()
        with connection.cursor() as cursor:
            cursor.execute("SELECT set_config('statement_timeout', %s, true)", [str(previous)])


TELEMETRY_SERIES_FIELDS = {
    'st_node_usage': ('node_uuid',),
    'st_node_cpu_core': ('node_uuid', 'core_index'),
    'st_node_network': ('node_uuid', 'port_name'),
    'st_node_accelerator': ('node_uuid', 'accelerator_id'),
    'st_node_accelerator_process': ('node_uuid', 'accelerator_id', 'pid', 'process_start_time_ns'),
    'st_plugin_metric': ('plugin_id', 'project_id', 'stream', 'entity_id', 'metric_name', 'sequence', 'partition'),
}


def query_telemetry(
    super_table: str, filters: tuple[tuple[str, str, object], ...], start_ms: int, end_ms: int,
) -> list[dict]:
    """查询指定节点或插件作用域内的降级行，逐项应用筛选。

    Args:
        super_table: 目标超级表名。
        filters: ``(字段名, 操作符, 取值)`` 三元组序列，仅支持 ``eq`` 与 ``in``。
        start_ms: 起始毫秒时间戳（含）。
        end_ms: 结束毫秒时间戳（含）。

    Returns:
        按 ``ts``、``id`` 升序排列的行字典列表。

    Raises:
        RuntimeError: 超级表不支持、过滤操作符/字段非法或缺少作用域限定。
    """
    model = _TELEMETRY_MODELS.get(super_table)
    if model is None:
        raise RuntimeError(f'TDengine 降级期间不支持 {super_table} 查询')
    fields = tuple(field.name for field in model._meta.concrete_fields if field.name not in {
        'id', 'created_at', 'migrated_at',
    })
    queryset = model.objects.filter(ts__gte=start_ms, ts__lte=end_ms)
    exact_filters: list[tuple[str, tuple[object, ...]]] = []
    for field, op, value in filters:
        if op not in ('eq', 'in'):
            raise RuntimeError(f'TDengine 降级期间 {super_table} 查询仅支持等值/集合过滤（收到 {op}）')
        if field not in fields:
            raise RuntimeError(f'TDengine 降级期间不支持 {super_table}.{field} 筛选')
        lookup = f'{field}__in' if op == 'in' else field
        queryset = queryset.filter(**{lookup: value})
        field_type = model._meta.get_field(field)
        choices = tuple(value) if op == 'in' else (value,)
        exact_filters.append((field, tuple(field_type.to_python(choice) for choice in choices)))
    scope_fields = {'plugin_id', 'project_id'} if super_table == 'st_plugin_metric' else {'node_uuid'}
    if not any(field in scope_fields and value for field, _, value in filters):
        scope = '/'.join(sorted(scope_fields))
        raise RuntimeError(f'TDengine 降级期间 {super_table} 查询缺少 {scope} 作用域筛选')
    return [row for row in _bounded_rows(queryset.order_by('ts', 'id').values(*fields))
            if all(row[field] in choices for field, choices in exact_filters)]


def _ms_or_now(timestamp: datetime | None) -> int:
    """把调用方时间归一为毫秒时间戳；缺省用当前时间。

    Args:
        timestamp: 采样时间；为 None 时取当前 UTC 时刻。

    Returns:
        Unix 毫秒时间戳。
    """
    if timestamp is None:
        return int(datetime.now(datetime_timezone.utc).timestamp() * 1000)
    if isinstance(timestamp, datetime):
        return datetime_to_unix_milliseconds(timestamp)
    return int(timestamp)


def _ms_to_iso(ms) -> str:
    """毫秒时间戳转 ISO 字符串，与 ``TDengineQuery._ms_to_datetime`` 一致。

    Args:
        ms: Unix 毫秒时间戳。

    Returns:
        UTC ISO 8601 字符串；转换失败返回空串。
    """
    try:
        return datetime.fromtimestamp(int(ms) / 1000, tz=datetime_timezone.utc).isoformat()
    except (TypeError, ValueError, OSError):
        return ""


@transaction.atomic
def write_node_usage_batch(
    *,
    node_uuid: str,
    cpu_usage: int,
    memory_used: int,
    swap_used: int,
    disk_io_read: int,
    disk_io_write: int,
    loadavg_1m: float,
    loadavg_5m: float,
    loadavg_15m: float,
    cpu_cores: list[dict] | None = None,
    network_io: dict | None = None,
    accelerators: list[dict] | None = None,
    timestamp: datetime | None = None,
    write_usage_row: bool = True,
) -> bool:
    """批量写入一批节点遥测（usage / cpu_core / network / accelerator）。

    Args:
        node_uuid: 节点 UUID。
        cpu_usage: CPU 总体使用率。
        memory_used: 已用内存字节数。
        swap_used: 已用 Swap 字节数。
        disk_io_read: 磁盘读取字节数。
        disk_io_write: 磁盘写入字节数。
        loadavg_1m: 1 分钟系统负载。
        loadavg_5m: 5 分钟系统负载。
        loadavg_15m: 15 分钟系统负载。
        cpu_cores: 每核 CPU 使用率列表。
        network_io: 按网卡名映射的收发字节字典。
        accelerators: 加速器遥测样本列表。
        timestamp: 采样时间；缺省取当前时间。
        write_usage_row: 是否写 ``TelemetryNodeUsage`` 主行。仅 cpu_core 或
            only network 的单族降级写入必须传 False——否则会在同一 ts 造出
            一条全零 usage 行，回迁后按同 ts 覆盖 TDengine 的真实 usage 数据。

    Returns:
        bool: 写入主库返回 True，已配置 TDengine 时丢弃历史采样返回 False。
    """
    from src.apps.tdengine import degradation
    if degradation.is_tdengine_enabled():
        degradation.record_history_drop(
            node_usage=int(write_usage_row), cpu_core=len(cpu_cores or ()),
            network=len(network_io or {}), accelerator=len(accelerators or ()),
        )
        return False
    ts = _ms_or_now(timestamp)
    if write_usage_row:
        TelemetryNodeUsage.objects.update_or_create(
            node_uuid=node_uuid,
            ts=ts,
            defaults={
                "cpu_usage": int(cpu_usage or 0),
                "memory_used": int(memory_used or 0),
                "swap_used": int(swap_used or 0),
                "disk_io_read": int(disk_io_read or 0),
                "disk_io_write": int(disk_io_write or 0),
                "loadavg_1m": float(loadavg_1m or 0.0),
                "loadavg_5m": float(loadavg_5m or 0.0),
                "loadavg_15m": float(loadavg_15m or 0.0),
            },
        )

    for core in cpu_cores or []:
        if not isinstance(core, dict):
            continue
        TelemetryCpuCoreUsage.objects.update_or_create(
            node_uuid=node_uuid,
            ts=ts,
            core_index=int(core.get("core_index") or 0),
            defaults={"usage": float(core.get("usage") or 0.0)},
        )

    for port_name, io_data in (network_io or {}).items():
        if isinstance(io_data, dict):
            bytes_sent = int(io_data.get("bytes_sent") or 0)
            bytes_recv = int(io_data.get("bytes_recv") or 0)
        else:
            bytes_sent = int(io_data or 0)
            bytes_recv = 0
        TelemetryNetworkUsage.objects.update_or_create(
            node_uuid=node_uuid,
            ts=ts,
            port_name=str(port_name)[:40],
            defaults={"bytes_sent": bytes_sent, "bytes_recv": bytes_recv},
        )

    for item in accelerators or []:
        if not isinstance(item, dict):
            continue
        accelerator_id = str(item.get("id") or "")[:80]
        if not accelerator_id:
            continue
        memory = item.get("memory") if isinstance(item.get("memory"), dict) else {}
        index = item.get("index")
        TelemetryAcceleratorUsage.objects.update_or_create(
            node_uuid=node_uuid,
            ts=ts,
            accelerator_id=accelerator_id,
            defaults={
                "accelerator_type": str(item.get("type") or "")[:64],
                "vendor": str(item.get("vendor") or "")[:64],
                "name": str(item.get("name") or accelerator_id)[:128],
                "device_index": int(index) if isinstance(index, int) else None,
                "usage": _optional_float(item.get("usage")),
                "memory_total": _optional_int(memory.get("total")),
                "memory_used": _optional_int(memory.get("used")),
                "memory_usage": _optional_float(memory.get("usage")),
                "temperature": _optional_float(item.get("temperature")),
                "power": _optional_float(item.get("power")),
            },
        )
    return True


def write_accelerator_process_batch(node_uuid: str, samples: list[dict]) -> int:
    """批量写入按进程加速器采样；返回写入条数。

    同一 ``(node_uuid, accelerator_id, pid, process_start_time_ns, ts)``
    重复到达时覆盖而非新增（重试/回放幂等）。整批在一个事务内，中途失败
    不留半批数据。

    Args:
        node_uuid: 节点 UUID。
        samples: 按进程加速器采样字典列表。

    Returns:
        成功写入或覆盖的采样条数。
    """
    from src.apps.tdengine import degradation
    if degradation.is_tdengine_enabled():
        degradation.record_history_drop(accelerator_process=len(samples or ()))
        return 0
    written = 0
    with transaction.atomic():
        for sample in samples or []:
            if not isinstance(sample, dict):
                continue
            try:
                accelerator_id = str(sample["accelerator_id"])[:80]
                pid = int(sample["pid"])
                process_start_time_ns = int(sample["process_start_time_ns"])
                ts = int(sample["ts"])
            except (KeyError, TypeError, ValueError):
                continue
            if not accelerator_id or pid <= 0 or process_start_time_ns <= 0 or ts <= 0:
                continue
            TelemetryAcceleratorProcess.objects.update_or_create(
                node_uuid=node_uuid,
                accelerator_id=accelerator_id,
                pid=pid,
                process_start_time_ns=process_start_time_ns,
                ts=ts,
                defaults={
                    "container_id": str(sample.get("container_id") or "host")[:128],
                    "gpu_mem_used_bytes": _optional_int(sample.get("gpu_mem_used_bytes")),
                    "sm_util_pct": _optional_float(sample.get("sm_util_pct")),
                    "enc_util_pct": _optional_float(sample.get("enc_util_pct")),
                    "dec_util_pct": _optional_float(sample.get("dec_util_pct")),
                    "job_id_hint": str(sample.get("job_id_hint") or "")[:128],
                },
            )
            written += 1
    return written


def write_plugin_metric(
    *,
    plugin_id: str,
    project_id: str,
    stream: str,
    entity_id: str,
    metric_name: str,
    sequence: int,
    numeric_value: float,
    source: str,
    partition: int,
    timestamp_ms: int | None = None,
) -> bool:
    """写入单条插件指标。

    Args:
        plugin_id: 插件 ID。
        project_id: 项目 ID。
        stream: 数据流标识。
        entity_id: 实体 ID。
        metric_name: 指标名称。
        sequence: 指标序号。
        numeric_value: 指标数值。
        source: 指标来源标识。
        partition: 分区号。
        timestamp_ms: 可选毫秒时间戳；缺省取当前 UTC 时刻。

    Returns:
        恒为 True（失败时抛异常由调用方处理）。
    """
    ts = int(timestamp_ms) if timestamp_ms else _ms_or_now(None)
    TelemetryPluginMetric.objects.update_or_create(
        plugin_id=plugin_id,
        project_id=project_id,
        stream=stream,
        entity_id=entity_id,
        ts=ts,
        metric_name=metric_name[:160],
        sequence=int(sequence or 0),
        partition=int(partition or 0),
        defaults={
            "numeric_value": float(numeric_value or 0.0),
            "source": str(source or "")[:32],
        },
    )
    return True


def write_plugin_metrics(records: Iterable[dict]) -> int:
    """批量写入插件指标；返回成功条数。整批一个事务，中途失败不留半批。

    Args:
        records: 插件指标记录字典可迭代对象。

    Returns:
        成功写入的记录条数。
    """
    written = 0
    with transaction.atomic():
        for record in records or []:
            if not isinstance(record, dict):
                continue
            try:
                ok = write_plugin_metric(
                    plugin_id=str(record.get("plugin_id") or ""),
                    project_id=str(record.get("project_id") or ""),
                    stream=str(record.get("stream") or ""),
                    entity_id=str(record.get("entity_id") or ""),
                    metric_name=str(record.get("metric_name") or ""),
                    sequence=int(record.get("sequence") or 0),
                    numeric_value=float(record.get("numeric_value") or 0.0),
                    source=str(record.get("source") or ""),
                    partition=int(record.get("partition") or 0),
                    timestamp_ms=int(record["timestamp_ms"]) if record.get("timestamp_ms") else None,
                )
            except (TypeError, ValueError):
                continue
            if ok:
                written += 1
    return written


def _optional_int(value) -> int | None:
    """将数值转为整数，非数值或空值返回 None。

    Args:
        value: 待转换的原始值。

    Returns:
        整数值或 None。
    """
    return int(value) if isinstance(value, (int, float)) and value is not None else None


def _optional_float(value) -> float | None:
    """将数值转为浮点数，非数值或空值返回 None。

    Args:
        value: 待转换的原始值。

    Returns:
        浮点数值或 None。
    """
    return float(value) if isinstance(value, (int, float)) and value is not None else None


def has_fallback_rows(
    model: type[django_models.Model],
    *,
    node_uuid: str | None = None,
    node_uuids: list[str] | None = None,
    start_ms: int | None = None,
    end_ms: int | None = None,
) -> bool:
    """轻量检查降级表在指定范围内是否存在行（单次索引 EXISTS）。

    Args:
        model: 目标降级 ORM 模型类。
        node_uuid: 可选单个节点 UUID 过滤条件。
        node_uuids: 可选节点 UUID 列表过滤条件。
        start_ms: 可选起始毫秒时间戳（含）。
        end_ms: 可选结束毫秒时间戳（含）。

    Returns:
        存在至少一条匹配行时返回 True，否则返回 False。
    """
    qs = model.objects.all()
    if node_uuid is not None:
        qs = qs.filter(node_uuid=str(node_uuid))
    elif node_uuids is not None:
        if not node_uuids:
            return False
        if len(node_uuids) == 1:
            qs = qs.filter(node_uuid=str(node_uuids[0]))
        else:
            qs = qs.filter(node_uuid__in=[str(u) for u in node_uuids])
    if start_ms is not None:
        qs = qs.filter(ts__gte=int(start_ms))
    if end_ms is not None:
        qs = qs.filter(ts__lte=int(end_ms))
    return qs.exists()


def _bucket_ts(ts: int, bucket_ms: int) -> int:
    """将毫秒时间戳向下对齐到指定时间桶起点。

    Args:
        ts: 原始毫秒时间戳。
        bucket_ms: 桶宽（毫秒）。

    Returns:
        对齐后的桶起始毫秒时间戳。
    """
    return (int(ts) // bucket_ms) * bucket_ms


def query_node_usage(
    node_uuid: str,
    start_time: str,
    end_time: str,
    *,
    bucket_ms: int | None = None,
) -> list[dict]:
    """查询节点使用率，行形状与 TDengine 一致（附 timestamp ISO 字符串）。

    Args:
        node_uuid: 节点 UUID。
        start_time: 窗口起点，毫秒数或 ISO 时间字符串。
        end_time: 窗口终点，毫秒数或 ISO 时间字符串。
        bucket_ms: 可选降采样桶宽（毫秒）。

    Returns:
        按时间戳升序排列的使用率行字典列表。
    """
    start_ms = _parse_ms(start_time)
    end_ms = _parse_ms(end_time)
    rows = (
        TelemetryNodeUsage.objects.filter(
            node_uuid=node_uuid, ts__gte=start_ms, ts__lte=end_ms,
        )
        .order_by("ts")
        .values(
            "ts", "cpu_usage", "memory_used", "swap_used",
            "disk_io_read", "disk_io_write",
            "loadavg_1m", "loadavg_5m", "loadavg_15m",
        )
    )
    if bucket_ms and bucket_ms > 0:
        buckets: dict[int, list[float]] = {}
        for row in _bounded_rows(rows):
            bts = _bucket_ts(row["ts"], bucket_ms)
            acc = buckets.get(bts)
            if acc is None:
                buckets[bts] = [
                    1.0,
                    float(row["cpu_usage"] or 0),
                    float(row["memory_used"] or 0),
                    float(row["swap_used"] or 0),
                    float(row["disk_io_read"] or 0),
                    float(row["disk_io_write"] or 0),
                    float(row["loadavg_1m"] or 0.0),
                    float(row["loadavg_5m"] or 0.0),
                    float(row["loadavg_15m"] or 0.0),
                ]
            else:
                acc[0] += 1.0
                acc[1] += float(row["cpu_usage"] or 0)
                acc[2] += float(row["memory_used"] or 0)
                acc[3] += float(row["swap_used"] or 0)
                acc[4] += float(row["disk_io_read"] or 0)
                acc[5] += float(row["disk_io_write"] or 0)
                acc[6] += float(row["loadavg_1m"] or 0.0)
                acc[7] += float(row["loadavg_5m"] or 0.0)
                acc[8] += float(row["loadavg_15m"] or 0.0)
        result = []
        for bts in sorted(buckets):
            acc = buckets[bts]
            cnt = acc[0]
            result.append({
                "ts": bts,
                "timestamp": _ms_to_iso(bts),
                "cpu_usage": int(round(acc[1] / cnt)),
                "memory_used": int(round(acc[2] / cnt)),
                "swap_used": int(round(acc[3] / cnt)),
                "disk_io_read": int(round(acc[4] / cnt)),
                "disk_io_write": int(round(acc[5] / cnt)),
                "loadavg_1m": acc[6] / cnt,
                "loadavg_5m": acc[7] / cnt,
                "loadavg_15m": acc[8] / cnt,
            })
        return result
    result = []
    for row in _bounded_rows(rows):
        row["timestamp"] = _ms_to_iso(row.get("ts", 0))
        result.append(row)
    return result


def query_cpu_core_usage(
    node_uuid: str,
    start_time: str,
    end_time: str,
    *,
    bucket_ms: int | None = None,
) -> list[dict]:
    """查询每核 CPU 使用率。

    Args:
        node_uuid: 节点 UUID。
        start_time: 窗口起点，毫秒数或 ISO 时间字符串。
        end_time: 窗口终点，毫秒数或 ISO 时间字符串。
        bucket_ms: 可选降采样桶宽（毫秒）。

    Returns:
        按时间戳和核心序号升序排列的行字典列表。
    """
    start_ms = _parse_ms(start_time)
    end_ms = _parse_ms(end_time)
    rows = (
        TelemetryCpuCoreUsage.objects.filter(
            node_uuid=node_uuid, ts__gte=start_ms, ts__lte=end_ms,
        )
        .order_by("ts", "core_index")
        .values("ts", "core_index", "usage")
    )
    if bucket_ms and bucket_ms > 0:
        buckets: dict[tuple[int, int], list[float]] = {}
        for row in _bounded_rows(rows):
            key = (_bucket_ts(row["ts"], bucket_ms), int(row["core_index"]))
            acc = buckets.get(key)
            if acc is None:
                buckets[key] = [1.0, float(row["usage"] or 0.0)]
            else:
                acc[0] += 1.0
                acc[1] += float(row["usage"] or 0.0)
        return [
            {"ts": bts, "core_index": core_index, "usage": acc[1] / acc[0]}
            for (bts, core_index), acc in sorted(buckets.items())
        ]
    return list(_bounded_rows(rows))


def query_network_usage(
    node_uuid: str,
    start_time: str,
    end_time: str,
    *,
    bucket_ms: int | None = None,
) -> list[dict]:
    """查询每网卡收发字节。

    Args:
        node_uuid: 节点 UUID。
        start_time: 窗口起点，毫秒数或 ISO 时间字符串。
        end_time: 窗口终点，毫秒数或 ISO 时间字符串。
        bucket_ms: 可选降采样桶宽（毫秒）。

    Returns:
        按时间戳和网卡名升序排列的行字典列表。
    """
    start_ms = _parse_ms(start_time)
    end_ms = _parse_ms(end_time)
    rows = (
        TelemetryNetworkUsage.objects.filter(
            node_uuid=node_uuid, ts__gte=start_ms, ts__lte=end_ms,
        )
        .order_by("ts", "port_name")
        .values("ts", "port_name", "bytes_sent", "bytes_recv")
    )
    if bucket_ms and bucket_ms > 0:
        buckets: dict[tuple[int, str], list[float]] = {}
        for row in _bounded_rows(rows):
            key = (_bucket_ts(row["ts"], bucket_ms), str(row["port_name"]))
            acc = buckets.get(key)
            if acc is None:
                buckets[key] = [1.0, float(row["bytes_sent"] or 0), float(row["bytes_recv"] or 0)]
            else:
                acc[0] += 1.0
                acc[1] += float(row["bytes_sent"] or 0)
                acc[2] += float(row["bytes_recv"] or 0)
        return [
            {
                "ts": bts,
                "port_name": port_name,
                "bytes_sent": int(round(acc[1] / acc[0])),
                "bytes_recv": int(round(acc[2] / acc[0])),
            }
            for (bts, port_name), acc in sorted(buckets.items())
        ]
    return list(_bounded_rows(rows))


def query_accelerator_usage(
    node_uuid: str,
    start_time: str,
    end_time: str,
    *,
    bucket_ms: int | None = None,
) -> list[dict]:
    """查询加速器时序。

    Args:
        node_uuid: 节点 UUID。
        start_time: 窗口起点，毫秒数或 ISO 时间字符串。
        end_time: 窗口终点，毫秒数或 ISO 时间字符串。
        bucket_ms: 可选降采样桶宽（毫秒）。

    Returns:
        按时间戳和加速器 ID 升序排列的行字典列表。
    """
    start_ms = _parse_ms(start_time)
    end_ms = _parse_ms(end_time)
    rows = (
        TelemetryAcceleratorUsage.objects.filter(
            node_uuid=node_uuid, ts__gte=start_ms, ts__lte=end_ms,
        )
        .order_by("ts", "accelerator_id")
        .values(
            "ts", "accelerator_id", "accelerator_type", "vendor", "name",
            "usage", "memory_total", "memory_used", "memory_usage",
            "temperature", "power", "device_index",
        )
    )
    if bucket_ms and bucket_ms > 0:
        buckets: dict[tuple[int, str], dict] = {}
        for row in _bounded_rows(rows):
            key = (_bucket_ts(row["ts"], bucket_ms), str(row["accelerator_id"]))
            entry = buckets.get(key)
            if entry is None:
                entry = {
                    "accelerator_type": row["accelerator_type"],
                    "vendor": row["vendor"],
                    "name": row["name"],
                    "memory_total": row["memory_total"],
                    "device_index": row["device_index"],
                    "sums": {"usage": 0.0, "memory_used": 0.0, "memory_usage": 0.0, "temperature": 0.0, "power": 0.0},
                    "counts": {"usage": 0, "memory_used": 0, "memory_usage": 0, "temperature": 0, "power": 0},
                }
                buckets[key] = entry
            else:
                if row["memory_total"] is not None:
                    entry["memory_total"] = row["memory_total"]
                if row["device_index"] is not None:
                    entry["device_index"] = row["device_index"]
            for field in ("usage", "memory_used", "memory_usage", "temperature", "power"):
                val = row[field]
                if val is not None:
                    entry["sums"][field] += float(val)
                    entry["counts"][field] += 1
        result = []
        for (bts, acc_id), entry in sorted(buckets.items()):
            sums = entry["sums"]
            counts = entry["counts"]
            result.append({
                "ts": bts,
                "accelerator_id": acc_id,
                "accelerator_type": entry["accelerator_type"],
                "vendor": entry["vendor"],
                "name": entry["name"],
                "device_index": entry["device_index"],
                "memory_total": entry["memory_total"],
                "usage": (sums["usage"] / counts["usage"]) if counts["usage"] else None,
                "memory_used": int(round(sums["memory_used"] / counts["memory_used"])) if counts["memory_used"] else None,
                "memory_usage": (sums["memory_usage"] / counts["memory_usage"]) if counts["memory_usage"] else None,
                "temperature": (sums["temperature"] / counts["temperature"]) if counts["temperature"] else None,
                "power": (sums["power"] / counts["power"]) if counts["power"] else None,
            })
        return result
    return list(_bounded_rows(rows))


def _multi_uuid_filter(node_uuids, queryset):
    """按节点集合过滤；``None`` 表示不限节点（all_nodes 作用域场景）。

    Args:
        node_uuids: 节点 UUID 序列，或 None 表示不过滤节点。
        queryset: 待过滤的 Django QuerySet。

    Returns:
        应用节点过滤条件后的 QuerySet。
    """
    if node_uuids is None:
        return queryset
    if len(node_uuids) == 1:
        return queryset.filter(node_uuid=str(node_uuids[0]))
    return queryset.filter(node_uuid__in=[str(u) for u in node_uuids])


def query_node_usage_multi(node_uuids, start_ms: int, end_ms: int) -> list[dict]:
    """多节点窗口查询 usage 主行（与 TDengine 查询行同键，含 ``node_uuid``）。

    ``node_uuids`` 为 None 时查询全部节点（插件 all_nodes 作用域的降级场景）。

    Args:
        node_uuids: 节点 UUID 序列，或 None 表示查询全部节点。
        start_ms: 起始毫秒时间戳（含）。
        end_ms: 结束毫秒时间戳（含）。

    Returns:
        按 ``ts``、``node_uuid`` 升序排列的行字典列表。
    """
    rows = (
        TelemetryNodeUsage.objects.filter(ts__gte=int(start_ms), ts__lte=int(end_ms))
        .order_by("ts", "node_uuid")
    )
    ordered = _multi_uuid_filter(node_uuids, rows)
    return list(_bounded_rows(ordered.values(
        "ts", "node_uuid", "cpu_usage", "memory_used", "swap_used",
        "disk_io_read", "disk_io_write", "loadavg_1m", "loadavg_5m", "loadavg_15m",
    )))


def query_cpu_core_multi(node_uuids, start_ms: int, end_ms: int) -> list[dict]:
    """多节点窗口查询每核 CPU（含 ``node_uuid`` / ``core_index``，行形与 TDengine 对齐）。

    Args:
        node_uuids: 节点 UUID 序列，或 None 表示查询全部节点。
        start_ms: 起始毫秒时间戳（含）。
        end_ms: 结束毫秒时间戳（含）。

    Returns:
        按 ``ts``、``node_uuid``、``core_index`` 升序排列的行字典列表。
    """
    ordered = _multi_uuid_filter(
        node_uuids,
        TelemetryCpuCoreUsage.objects.filter(ts__gte=int(start_ms), ts__lte=int(end_ms)).order_by(
            "ts", "node_uuid", "core_index"),
    )
    return list(_bounded_rows(ordered.values("ts", "node_uuid", "core_index", "usage")))


def query_network_multi(node_uuids, start_ms: int, end_ms: int) -> list[dict]:
    """多节点窗口查询每网卡收发（含 ``node_uuid`` / ``port_name``）。

    Args:
        node_uuids: 节点 UUID 序列，或 None 表示查询全部节点。
        start_ms: 起始毫秒时间戳（含）。
        end_ms: 结束毫秒时间戳（含）。

    Returns:
        按 ``ts``、``node_uuid``、``port_name`` 升序排列的行字典列表。
    """
    ordered = _multi_uuid_filter(
        node_uuids,
        TelemetryNetworkUsage.objects.filter(ts__gte=int(start_ms), ts__lte=int(end_ms)).order_by(
            "ts", "node_uuid", "port_name"),
    )
    return list(_bounded_rows(ordered.values("ts", "node_uuid", "port_name", "bytes_sent", "bytes_recv")))


def query_accelerator_multi(node_uuids, start_ms: int, end_ms: int) -> list[dict]:
    """多节点窗口查询加速器时序（行形与 ``query_accelerator_usage`` 对齐 + ``node_uuid``）。

    Args:
        node_uuids: 节点 UUID 序列，或 None 表示查询全部节点。
        start_ms: 起始毫秒时间戳（含）。
        end_ms: 结束毫秒时间戳（含）。

    Returns:
        按 ``ts``、``node_uuid``、``accelerator_id`` 升序排列的行字典列表。
    """
    ordered = _multi_uuid_filter(
        node_uuids,
        TelemetryAcceleratorUsage.objects.filter(
            ts__gte=int(start_ms), ts__lte=int(end_ms),
        ).order_by("ts", "node_uuid", "accelerator_id"),
    )
    return list(_bounded_rows(
        ordered.values(
            "ts", "node_uuid", "accelerator_id", "accelerator_type", "vendor", "name",
            "usage", "memory_total", "memory_used", "memory_usage",
            "temperature", "power", "device_index",
        )
    ))


def query_accelerator_process(node_uuid: str, start_ms: int, end_ms: int) -> list[dict]:
    """单节点窗口查询按进程加速器采样（行形与写入侧字段对齐）。

    Args:
        node_uuid: 节点 UUID。
        start_ms: 起始毫秒时间戳（含）。
        end_ms: 结束毫秒时间戳（含）。

    Returns:
        按 ``ts``、``accelerator_id``、``pid`` 升序排列的行字典列表。
    """
    return list(_bounded_rows(
        TelemetryAcceleratorProcess.objects.filter(
            node_uuid=str(node_uuid), ts__gte=int(start_ms), ts__lte=int(end_ms),
        )
        .order_by("ts", "accelerator_id", "pid")
        .values(
            "ts", "node_uuid", "accelerator_id", "pid", "process_start_time_ns",
            "container_id", "gpu_mem_used_bytes", "sm_util_pct", "enc_util_pct",
            "dec_util_pct", "job_id_hint",
        )
    ))


def query_plugin_metrics(
    *,
    plugin_id: str,
    stream: str,
    entity_id: str,
    start_time: str,
    end_time: str,
) -> list[dict]:
    """查询插件指标时序（插件 tracking 场景的降级读取路径）。

    ``entity_id`` 为空串时不做实体过滤（查询该插件该流全部实体）；
    ``start_time``/``end_time`` 接受毫秒 int 或 ISO 字符串。

    Args:
        plugin_id: 插件 ID。
        stream: 数据流标识。
        entity_id: 实体 ID；为空串时不按实体过滤。
        start_time: 窗口起点，毫秒数或 ISO 时间字符串。
        end_time: 窗口终点，毫秒数或 ISO 时间字符串。

    Returns:
        按 ``ts``、``sequence`` 升序排列的插件指标行字典列表。
    """
    start_ms = _parse_ms(start_time)
    end_ms = _parse_ms(end_time)
    queryset = TelemetryPluginMetric.objects.filter(
        plugin_id=plugin_id, stream=stream,
        ts__gte=start_ms, ts__lte=end_ms,
    )
    if entity_id:
        queryset = queryset.filter(entity_id=entity_id)
    return list(_bounded_rows(
        queryset
        .order_by("ts", "sequence")
        .values(
            "ts", "plugin_id", "project_id", "stream", "entity_id",
            "metric_name", "sequence", "numeric_value", "source", "partition",
        )
    ))


def get_last_node_usage(node_uuid: str) -> dict | None:
    """获取节点最近一条使用率记录（降级表）。

    Args:
        node_uuid: 节点 UUID。

    Returns:
        dict | None: 最近一行（键与 TDengine ``LAST_ROW(*)`` 对齐，
        含 ``timestamp`` ISO 字符串）；无数据返回 None。
    """
    row = (
        TelemetryNodeUsage.objects.filter(node_uuid=str(node_uuid))
        .order_by("-ts")
        .values(
            "ts", "node_uuid", "cpu_usage", "memory_used", "swap_used",
            "disk_io_read", "disk_io_write",
            "loadavg_1m", "loadavg_5m", "loadavg_15m",
        )
        .first()
    )
    if row is None:
        return None
    row["timestamp"] = _ms_to_iso(row.get("ts", 0))
    return row


def get_latest_usage_for_nodes(node_uuids: list[str]) -> dict[str, dict]:
    """批量获取多个节点各自最新一条使用率记录（降级表）。

    逐节点取最新行而不是一次 ``GROUP BY``，因为 SQLite 下 ``order_by`` 与
    ``distinct`` 组合不可靠；节点数在调用方有界（大屏取前 5），N 次主键
    索引查询代价可忽略。

    Args:
        node_uuids: 节点 UUID 列表。

    Returns:
        dict[str, dict]: node_uuid -> 最新指标字典，无数据的节点不出现在结果中。
    """
    result: dict[str, dict] = {}
    for uid in node_uuids or []:
        row = get_last_node_usage(str(uid))
        if row is not None:
            result[str(uid)] = row
    return result


def has_node_usage_data(node_uuid: str) -> bool:
    """判断节点在降级表中是否已有任何遥测行。

    Args:
        node_uuid: 节点 UUID。

    Returns:
        bool: 有数据为 True。
    """
    return TelemetryNodeUsage.objects.filter(node_uuid=str(node_uuid)).exists()


def _parse_ms(time_str: str | int | float) -> int:
    """把时间参数解析为毫秒。

    接受毫秒整数/浮点、"纯数字字符串"（查询参数经 URL 传递后的形态）与
    ISO 日期字符串三种形态。纯数字字符串必须支持：运行期非降级路径的
    ``_parse_to_ms`` 接受它，若降级路径不接受，同一请求会在 TDengine
    故障瞬间从"有数据"变成 500/空图。

    Args:
        time_str: 毫秒数或 ISO 时间字符串。

    Returns:
        int: Unix 毫秒时间戳。

    Raises:
        ValueError: 无法解析或非正数。
    """
    if isinstance(time_str, bool):
        raise ValueError(f"无效的时间参数: {time_str}")
    if isinstance(time_str, (int, float)):
        if not math.isfinite(time_str):
            raise ValueError(f"无效的时间参数: {time_str}")
        value = int(time_str)
    else:
        text = str(time_str or "").strip()
        if not text:
            raise ValueError("时间参数不能为空")
        # 与 query._parse_to_ms 同口径：只把 >= 12 位数字串当毫秒，
        # 8 位紧凑日期仍走 ISO 解析。
        if text.isdigit() and len(text) >= 12:
            value = int(text)
        else:
            try:
                parsed = datetime.fromisoformat(text)
            except ValueError:
                return datetime_to_unix_milliseconds(text)
            if parsed.tzinfo is None:
                from django.utils import timezone as dj_timezone

                parsed = parsed.replace(tzinfo=dj_timezone.get_default_timezone())
            return int(parsed.timestamp() * 1000)
    if value <= 0:
        raise ValueError(f"无效的时间参数: {time_str}")
    return value


def pending_batch(model: type[django_models.Model], limit: int) -> QuerySet:
    """取待回迁批次（未标记迁移的行，按时间升序）。

    Args:
        model: 降级 ORM 模型类。
        limit: 本批返回的最大行数（至少为 1）。

    Returns:
        按 ``ts``、``id`` 升序切片后的 QuerySet。
    """
    return model.objects.filter(migrated_at__isnull=True).order_by("ts", "id")[: max(1, int(limit))]


def write_disk_health_batch(
    *,
    node_uuid: str,
    samples: list[dict],
    timestamp: datetime | None = None,
) -> bool:
    """写入磁盘健康降级行；同一设备同一采样点幂等覆盖。

    ``samples`` 每项必须带 ``device_fingerprint``，其余字段缺失写 NULL
    而不是 0——读不到温度与写入 0 度是完全不同的运维含义。

    Args:
        node_uuid: 节点 UUID。
        samples: 磁盘健康采样字典列表。
        timestamp: 采样时间；缺省取当前 UTC 时刻。

    Returns:
        写入主库返回 True，已配置 TDengine 时丢弃历史采样返回 False。
    """
    from src.apps.tdengine import degradation
    if degradation.is_tdengine_enabled():
        degradation.record_history_drop(disk_health=len(samples or ()))
        return False
    ts = _ms_or_now(timestamp)
    for sample in samples or []:
        if not isinstance(sample, dict):
            continue
        fingerprint = str(sample.get("device_fingerprint") or "").strip()
        if not fingerprint:
            continue
        TelemetryNodeDiskHealth.objects.update_or_create(
            node_uuid=node_uuid,
            device_fingerprint=fingerprint[:128],
            ts=ts,
            defaults={
                "temperature_c": _nullable_int(sample.get("temperature_c")),
                "wear_level_percent": _nullable_int(sample.get("wear_level_percent")),
                "power_on_hours": _nullable_int(sample.get("power_on_hours")),
                "reallocated_sectors": _nullable_int(sample.get("reallocated_sectors")),
                "status_code": _nullable_int(sample.get("status_code")),
            },
        )
    return True


def query_disk_health(node_uuid: str, start_ms: int, end_ms: int) -> list[dict]:
    """按时间范围查询磁盘健康降级行。

    Args:
        node_uuid: 节点 UUID。
        start_ms: 起始毫秒时间戳（含）。
        end_ms: 结束毫秒时间戳（含）。

    Returns:
        按 ``ts`` 升序排列的磁盘健康行字典列表。
    """
    rows = TelemetryNodeDiskHealth.objects.filter(
        node_uuid=node_uuid, ts__gte=int(start_ms), ts__lte=int(end_ms),
    ).order_by("ts")
    return [
        {
            "ts": row.ts,
            "device_fingerprint": row.device_fingerprint,
            "temperature_c": row.temperature_c,
            "wear_level_percent": row.wear_level_percent,
            "power_on_hours": row.power_on_hours,
            "reallocated_sectors": row.reallocated_sectors,
            "status_code": row.status_code,
        }
        for row in _bounded_rows(rows)
    ]


def _nullable_int(value: object) -> int | None:
    """把上报值规约为整数；非数字返回 None 而不是 0。

    Args:
        value: 待规约的原始上报值。

    Returns:
        规约后的整数；为空、布尔或无法解析时返回 None。
    """
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def delete_migrated(model: type[django_models.Model], rows: list[django_models.Model]) -> int:
    """只删除成功回放且内容仍与回放快照一致的行。

    Args:
        model: 降级 ORM 模型类。
        rows: 成功回放时的行对象快照列表。

    Returns:
        实际删除的行数。
    """
    deleted = 0
    for batch in iter_batched(rows, 32):
        snapshots = Q()
        for row in batch:
            snapshots |= Q(pk=row.pk, **model_to_dict(row, exclude=('id', 'migrated_at')))
        count, _ = model.objects.filter(snapshots, migrated_at__isnull=True).delete()
        deleted += count
    return deleted


def quarantine_rows(
    model: type[django_models.Model],
    family: str,
    entries: list[tuple[django_models.Model, str]],
) -> int:
    """把无法回迁的降级行复制到隔离表并删除原行。

    Args:
        model: 降级表模型。
        family: 遥测族标识。
        entries: ``(降级行, 隔离原因)`` 列表。

    Returns:
        成功隔离并移除的降级行数。
    """
    from src.apps.tdengine.models import TelemetryFallbackQuarantine

    if not entries:
        return 0
    quarantined = 0
    with transaction.atomic():
        for row, reason in entries:
            expected = model_to_dict(row, exclude=("id", "migrated_at"))
            snapshot = model.objects.filter(pk=row.pk).values().first()
            if snapshot is None:
                continue
            delete_filter = Q(pk=row.pk, migrated_at__isnull=True, **expected)
            deleted, _ = model.objects.filter(delete_filter).delete()
            if not deleted:
                continue
            payload = json.loads(json.dumps(snapshot, cls=DjangoJSONEncoder))
            TelemetryFallbackQuarantine.objects.update_or_create(
                family=family,
                source_pk=row.pk,
                defaults={
                    "node_uuid": str(snapshot.get("node_uuid") or "")[:64],
                    "reason": str(reason)[:64],
                    "payload": payload,
                },
            )
            quarantined += deleted
    return quarantined


def purge_older_than(model: type[django_models.Model], days: int) -> int:
    """按保留期清理未配置模式下的降级行（对齐 TDengine KEEP 语义）。

    Args:
        model: 降级 ORM 模型类。
        days: 数据保留天数。

    Returns:
        删除的过期行数。
    """
    cutoff = datetime.now(datetime_timezone.utc) - timedelta(days=days)
    deleted, _ = model.objects.filter(ts__lt=int(cutoff.timestamp() * 1000)).delete()
    return deleted
