"""TDengine 不可用降级遥测 Redis Stream (``sm:gateway:telemetry_fallback``) 消费者。

使用模块本地 ``@fallback_table_handler`` 装饰器注册 7 张降级表的幂等批量入库处理器，
从 ``sm:gateway:telemetry_fallback`` 读取批量行写入 ``src.apps.tdengine.models``，
``ignore_conflicts=True`` 保证重复重放安全。
"""
from __future__ import annotations

import json
import os
import socket
import threading
from collections.abc import Callable, Mapping
from types import MappingProxyType
from typing import Any

from django.db import transaction

from src.apps.tdengine import degradation
from src.apps.tdengine.fallback import iter_batched
from src.apps.tdengine.models import (
    TelemetryAcceleratorProcess,
    TelemetryAcceleratorUsage,
    TelemetryCpuCoreUsage,
    TelemetryNetworkUsage,
    TelemetryNodeDiskHealth,
    TelemetryNodeUsage,
    TelemetryPluginMetric,
)
from src.util.cache_keys import CACHE_STREAM_TELEMETRY_FALLBACK
from src.util.logger import Log
from src.util.redis_client import get_redis_client

FallbackHandlerFn = Callable[[list[tuple[str, dict[str, Any]]]], int]
_TABLE_REGISTRY: dict[str, FallbackHandlerFn] = {}

FALLBACK_CONSUMER_GROUP = "django-telemetry-fallback"
_HISTORY_TABLE_FAMILIES = {
    "st_node_usage": "node_usage",
    "st_node_cpu_core": "cpu_core",
    "st_node_network": "network",
    "st_node_accelerator": "accelerator",
    "st_node_accelerator_process": "accelerator_process",
    "st_node_disk_health": "disk_health",
}


def fallback_table_handler(table_name: str):
    """注册一个遥测降级表的批量入库处理器。"""
    key = str(table_name or "").strip()
    if not key:
        raise ValueError("table_name 不能为空")

    def _decorator(fn: FallbackHandlerFn) -> FallbackHandlerFn:
        """把处理器登记到降级表注册表；表名重复时抛错。"""
        if key in _TABLE_REGISTRY:
            raise ValueError(f"重复注册遥测降级表处理器: {key}")
        _TABLE_REGISTRY[key] = fn
        return fn

    return _decorator


def _ival(v: Any, default: int = 0) -> int:
    """宽松转整数，失败返回默认值。"""
    try:
        return int(v) if v is not None else default
    except (TypeError, ValueError):
        return default


def _opt_ival(v: Any) -> int | None:
    """转可空整数，失败返回 None。"""
    if v is None:
        return None
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _fval(v: Any, default: float = 0.0) -> float:
    """宽松转浮点数，失败返回默认值。"""
    try:
        return float(v) if v is not None else default
    except (TypeError, ValueError):
        return default


def _opt_fval(v: Any) -> float | None:
    """转可空浮点数，失败返回 None。"""
    if v is None:
        return None
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


_REQUIRED_TEXT_FIELDS: MappingProxyType[str, tuple[str, ...]] = MappingProxyType({
    "st_node_network": ("port_name",),
    "st_node_accelerator": ("accelerator_id",),
    "st_node_disk_health": ("device_fingerprint",),
    "st_node_accelerator_process": ("accelerator_id",),
    "st_plugin_metric": ("plugin_id", "project_id", "stream", "entity_id", "metric_name"),
})
_REQUIRED_POSITIVE_FIELDS: MappingProxyType[str, tuple[str, ...]] = MappingProxyType({
    "st_node_accelerator_process": ("pid", "process_start_time_ns"),
})
_REQUIRED_NON_NEGATIVE_FIELDS: MappingProxyType[str, tuple[str, ...]] = MappingProxyType({
    "st_node_cpu_core": ("core_index",),
    "st_plugin_metric": ("sequence", "partition"),
})


def _int_or_none(value: Any) -> int | None:
    """解析精确整数；拒绝布尔值与无法无损转换的文本/浮点。"""
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        return value
    if isinstance(value, float) and value.is_integer():
        return int(value)
    if isinstance(value, str):
        text = value.strip()
        if not text or not text.lstrip("-").isdigit():
            return None
        return int(text)
    return None


def _normalize_fallback_row(
    table: str,
    node_uuid: str,
    row: dict[str, Any],
) -> dict[str, Any] | None:
    """校验网关降级行；不可回迁的行明确丢弃并返回 ``None``。

    Gateway 发布的是 ``{table,node_uuid,rows:[...]}`` 批次；旧版消费者误把
    整个批次当成单行，导致 ``ts=0``、``port_name=''`` 的 poison 行永久卡在
    回迁队列。这里在落库前拒绝缺失时间戳、空标识的行。
    """
    normalized_uuid = str(node_uuid or "").strip()
    if not normalized_uuid:
        return None
    ts = _int_or_none(row.get("ts"))
    if ts is None or ts <= 0:
        return None
    for field in _REQUIRED_TEXT_FIELDS.get(table, ()):
        if not str(row.get(field) or "").strip():
            return None
    for field in _REQUIRED_POSITIVE_FIELDS.get(table, ()):
        value = _int_or_none(row.get(field))
        if value is None or value <= 0:
            return None
    for field in _REQUIRED_NON_NEGATIVE_FIELDS.get(table, ()):
        value = _int_or_none(row.get(field))
        if value is None or value < 0:
            return None
    normalized = dict(row)
    normalized["ts"] = ts
    return normalized


def _payload_rows(payload: Any) -> list[dict[str, Any]]:
    """兼容网关批量载荷与历史单行载荷，返回行列表。"""
    if not isinstance(payload, dict):
        return []
    rows = payload.get("rows")
    if isinstance(rows, list):
        return [row for row in rows if isinstance(row, dict)]
    return [payload]


@fallback_table_handler("st_node_usage")
def _insert_node_usage(items: list[tuple[str, dict[str, Any]]]) -> int:
    """批量写入 st_node_usage 降级表，返回写入行数。"""
    objs = [
        TelemetryNodeUsage(
            node_uuid=node_uuid,
            ts=_ival(row.get("ts")),
            cpu_usage=_ival(row.get("cpu_usage")),
            memory_used=_ival(row.get("memory_used")),
            swap_used=_ival(row.get("swap_used")),
            disk_io_read=_ival(row.get("disk_io_read")),
            disk_io_write=_ival(row.get("disk_io_write")),
            loadavg_1m=_fval(row.get("loadavg_1m")),
            loadavg_5m=_fval(row.get("loadavg_5m")),
            loadavg_15m=_fval(row.get("loadavg_15m")),
        )
        for node_uuid, row in items
    ]
    TelemetryNodeUsage.objects.bulk_create(objs, ignore_conflicts=True)
    return len(objs)


@fallback_table_handler("st_node_cpu_core")
def _insert_cpu_core(items: list[tuple[str, dict[str, Any]]]) -> int:
    """批量写入 st_node_cpu_core 降级表，返回写入行数。"""
    objs = [
        TelemetryCpuCoreUsage(
            node_uuid=node_uuid,
            core_index=_ival(row.get("core_index")),
            ts=_ival(row.get("ts")),
            usage=_fval(row.get("usage")),
        )
        for node_uuid, row in items
    ]
    TelemetryCpuCoreUsage.objects.bulk_create(objs, ignore_conflicts=True)
    return len(objs)


@fallback_table_handler("st_node_network")
def _insert_network(items: list[tuple[str, dict[str, Any]]]) -> int:
    """批量写入 st_node_network 降级表，返回写入行数。"""
    objs = [
        TelemetryNetworkUsage(
            node_uuid=node_uuid,
            port_name=str(row.get("port_name") or "")[:40],
            ts=_ival(row.get("ts")),
            bytes_sent=_ival(row.get("bytes_sent")),
            bytes_recv=_ival(row.get("bytes_recv")),
        )
        for node_uuid, row in items
    ]
    TelemetryNetworkUsage.objects.bulk_create(objs, ignore_conflicts=True)
    return len(objs)


@fallback_table_handler("st_node_accelerator")
def _insert_accelerator(items: list[tuple[str, dict[str, Any]]]) -> int:
    """批量写入 st_node_accelerator 降级表，返回写入行数。"""
    objs = [
        TelemetryAcceleratorUsage(
            node_uuid=node_uuid,
            accelerator_id=str(row.get("accelerator_id") or "")[:80],
            accelerator_type=str(row.get("accelerator_type") or "")[:64],
            vendor=str(row.get("vendor") or "")[:64],
            name=str(row.get("name") or "")[:128],
            device_index=_opt_ival(row.get("device_index")),
            ts=_ival(row.get("ts")),
            usage=_opt_fval(row.get("usage")),
            memory_total=_opt_ival(row.get("memory_total")),
            memory_used=_opt_ival(row.get("memory_used")),
            memory_usage=_opt_fval(row.get("memory_usage")),
            temperature=_opt_fval(row.get("temperature")),
            power=_opt_fval(row.get("power")),
        )
        for node_uuid, row in items
    ]
    TelemetryAcceleratorUsage.objects.bulk_create(objs, ignore_conflicts=True)
    return len(objs)


@fallback_table_handler("st_node_disk_health")
def _insert_disk_health(items: list[tuple[str, dict[str, Any]]]) -> int:
    """批量写入 st_node_disk_health 降级表，返回写入行数。"""
    objs = [
        TelemetryNodeDiskHealth(
            node_uuid=node_uuid,
            device_fingerprint=str(row.get("device_fingerprint") or "")[:128],
            ts=_ival(row.get("ts")),
            temperature_c=_opt_ival(row.get("temperature_c")),
            wear_level_percent=_opt_ival(row.get("wear_level_percent")),
            power_on_hours=_opt_ival(row.get("power_on_hours")),
            reallocated_sectors=_opt_ival(row.get("reallocated_sectors")),
            status_code=_opt_ival(row.get("status_code")),
        )
        for node_uuid, row in items
    ]
    TelemetryNodeDiskHealth.objects.bulk_create(objs, ignore_conflicts=True)
    return len(objs)


@fallback_table_handler("st_node_accelerator_process")
def _insert_accelerator_process(items: list[tuple[str, dict[str, Any]]]) -> int:
    """批量写入 st_node_accelerator_process 降级表，返回写入行数。"""
    objs = [
        TelemetryAcceleratorProcess(
            node_uuid=node_uuid,
            accelerator_id=str(row.get("accelerator_id") or "")[:80],
            pid=_ival(row.get("pid")),
            container_id=str(row.get("container_id") or "host")[:128],
            process_start_time_ns=_ival(row.get("process_start_time_ns")),
            ts=_ival(row.get("ts")),
            gpu_mem_used_bytes=_opt_ival(row.get("gpu_mem_used_bytes")),
            sm_util_pct=_opt_fval(row.get("sm_util_pct")),
            enc_util_pct=_opt_fval(row.get("enc_util_pct")),
            dec_util_pct=_opt_fval(row.get("dec_util_pct")),
            job_id_hint=str(row.get("job_id_hint") or "")[:128],
        )
        for node_uuid, row in items
    ]
    TelemetryAcceleratorProcess.objects.bulk_create(objs, ignore_conflicts=True)
    return len(objs)


@fallback_table_handler("st_plugin_metric")
def _insert_plugin_metric(items: list[tuple[str, dict[str, Any]]]) -> int:
    """批量写入 st_plugin_metric 降级表，返回写入行数。"""
    objs = [
        TelemetryPluginMetric(
            plugin_id=str(row.get("plugin_id") or "")[:100],
            project_id=str(row.get("project_id") or "")[:128],
            stream=str(row.get("stream") or "")[:80],
            entity_id=str(row.get("entity_id") or "")[:128],
            metric_name=str(row.get("metric_name") or "")[:160],
            sequence=_ival(row.get("sequence")),
            numeric_value=_fval(row.get("numeric_value")),
            source=str(row.get("source") or "")[:32],
            partition=_ival(row.get("partition")),
            ts=_ival(row.get("ts")),
        )
        for _node_uuid, row in items
    ]
    TelemetryPluginMetric.objects.bulk_create(objs, ignore_conflicts=True)
    return len(objs)


FALLBACK_TABLE_HANDLERS: MappingProxyType[str, FallbackHandlerFn] = MappingProxyType(dict(_TABLE_REGISTRY))


def _decode_stream_fields(raw_fields: Mapping[Any, Any]) -> dict[str, str]:
    """把 Redis Stream 原始字段（bytes）解码为字符串字典。"""
    decoded: dict[str, str] = {}
    for k, v in raw_fields.items():
        ks = k.decode("utf-8", errors="replace") if isinstance(k, bytes) else str(k)
        vs = v.decode("utf-8", errors="replace") if isinstance(v, bytes) else str(v)
        decoded[ks] = vs
    return decoded


class TelemetryFallbackConsumer:
    """``sm:gateway:telemetry_fallback`` Redis Stream 批量降级落库消费者。"""

    def __init__(
        self,
        *,
        stream_key: str = CACHE_STREAM_TELEMETRY_FALLBACK,
        group_name: str = FALLBACK_CONSUMER_GROUP,
        consumer_name: str | None = None,
        redis_factory=None,
    ):
        """初始化 Stream key、消费组名与消费者标识。"""
        self.stream_key = stream_key
        self.group_name = group_name
        self.consumer_name = consumer_name or f"{socket.gethostname()}-{os.getpid()}"
        self._redis_factory = redis_factory or (lambda: get_redis_client(write=True))
        self._group_ready = False
        self._claim_cursor = "0-0"
        self._claim_pending = True
        self._stop_event = threading.Event()

    def stop(self) -> None:
        """发出停止信号，消费循环将在本轮结束后退出。"""
        self._stop_event.set()

    def _ensure_group(self, client) -> None:
        """确保消费组已创建（BUSYGROUP 视为已存在）。"""
        if self._group_ready:
            return
        try:
            client.xgroup_create(self.stream_key, self.group_name, id="0", mkstream=True)
        except Exception as exc:
            if "BUSYGROUP" not in str(exc):
                raise
        self._group_ready = True

    def run_once(self, *, count: int = 200, block_ms: int = 1000) -> int:
        """读取一批 Stream 消息，归一化后按表批量入库并 ACK。

        Returns:
            本批实际写入的总行数。
        """
        client = self._redis_factory()
        self._ensure_group(client)
        count = max(1, min(200, int(count)))
        batches = []
        if self._claim_pending:
            # Rotate between reclaiming idle pending entries and new messages.
            # Repeated inserts are idempotent; no second consumer may claim active work.
            try:
                result = client.xautoclaim(
                    self.stream_key, self.group_name, self.consumer_name,
                    min_idle_time=60_000, start_id=self._claim_cursor, count=count,
                )
            except AttributeError:
                result = None
            if isinstance(result, (tuple, list)) and len(result) >= 2:
                self._claim_cursor = result[0]
                entries = result[1]
                if isinstance(entries, (tuple, list)) and entries:
                    batches = [(self.stream_key, entries)]
        self._claim_pending = not self._claim_pending
        if not batches:
            batches = client.xreadgroup(
                self.group_name,
                self.consumer_name,
                {self.stream_key: ">"},
                count=count,
                block=int(block_ms),
            )
        if not batches:
            return 0

        configured = degradation.is_tdengine_enabled()
        discarded: dict[str, int] = {}
        grouped: dict[str, list[tuple[str, dict[str, Any]]]] = {}
        ack_ids: list[Any] = []
        dropped: dict[str, int] = {}
        for _stream, entries in batches:
            for entry_id, raw_fields in entries:
                fields = _decode_stream_fields(raw_fields)
                table = str(fields.get("table") or "").strip()
                node_uuid = str(fields.get("node_uuid") or "").strip()
                try:
                    payload = json.loads(fields.get("payload") or "{}")
                except (TypeError, ValueError):
                    dropped[table or "unknown"] = dropped.get(table or "unknown", 0) + 1
                    ack_ids.append(entry_id)
                    continue
                if configured and table in _HISTORY_TABLE_FAMILIES:
                    family = _HISTORY_TABLE_FAMILIES[table]
                    discarded[family] = discarded.get(family, 0) + len(_payload_rows(payload))
                    ack_ids.append(entry_id)
                    continue
                if table in FALLBACK_TABLE_HANDLERS:
                    for row in _payload_rows(payload):
                        normalized = _normalize_fallback_row(table, node_uuid, row)
                        if normalized is None:
                            dropped[table] = dropped.get(table, 0) + 1
                            continue
                        grouped.setdefault(table, []).append((node_uuid, normalized))
                else:
                    dropped[table or "unknown"] = dropped.get(table or "unknown", 0) + 1
                ack_ids.append(entry_id)

        inserted = 0
        if grouped:
            for table, items in grouped.items():
                for chunk in iter_batched(items, 500):
                    with transaction.atomic():
                        inserted += FALLBACK_TABLE_HANDLERS[table](list(chunk))
        if dropped:
            summary = ", ".join(f"{table}={count}" for table, count in sorted(dropped.items()))
            Log.warning(f"[TelemetryFallback] 丢弃不可回迁的降级遥测批次: {summary}")
        if ack_ids:
            client.xack(self.stream_key, self.group_name, *ack_ids)
        if discarded:
            degradation.record_history_drop(**discarded)
        return inserted

    def run(self, stop_event: threading.Event | None = None) -> None:
        """消费主循环：持续读批入库，异常时指数退避重试直到停止。"""
        stop_flag = stop_event or self._stop_event
        backoff = 1.0
        Log.info(f"[TelemetryFallback] Stream 消费者启动 stream={self.stream_key} consumer={self.consumer_name}")
        while not stop_flag.is_set():
            try:
                self.run_once(count=32, block_ms=1000)
                backoff = 1.0
            except Exception as exc:
                Log.warning(f"[TelemetryFallback] 读取 Redis Stream 异常，{backoff:.1f}s 后重试: {exc}")
                stop_flag.wait(backoff)
                backoff = min(backoff * 2, 15.0)
        Log.info("[TelemetryFallback] Stream 消费者已停止")
