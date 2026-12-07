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


def fallback_table_handler(table_name: str):
    key = str(table_name or "").strip()
    if not key:
        raise ValueError("table_name 不能为空")

    def _decorator(fn: FallbackHandlerFn) -> FallbackHandlerFn:
        if key in _TABLE_REGISTRY:
            raise ValueError(f"重复注册遥测降级表处理器: {key}")
        _TABLE_REGISTRY[key] = fn
        return fn

    return _decorator


def _ival(v: Any, default: int = 0) -> int:
    try:
        return int(v) if v is not None else default
    except (TypeError, ValueError):
        return default


def _opt_ival(v: Any) -> int | None:
    if v is None:
        return None
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _fval(v: Any, default: float = 0.0) -> float:
    try:
        return float(v) if v is not None else default
    except (TypeError, ValueError):
        return default


def _opt_fval(v: Any) -> float | None:
    if v is None:
        return None
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


@fallback_table_handler("st_node_usage")
def _insert_node_usage(items: list[tuple[str, dict[str, Any]]]) -> int:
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
        self.stream_key = stream_key
        self.group_name = group_name
        self.consumer_name = consumer_name or f"{socket.gethostname()}-{os.getpid()}"
        self._redis_factory = redis_factory or (lambda: get_redis_client(write=True))
        self._group_ready = False
        self._stop_event = threading.Event()

    def stop(self) -> None:
        self._stop_event.set()

    def _ensure_group(self, client) -> None:
        if self._group_ready:
            return
        try:
            client.xgroup_create(self.stream_key, self.group_name, id="0", mkstream=True)
        except Exception as exc:
            if "BUSYGROUP" not in str(exc):
                raise
        self._group_ready = True

    def run_once(self, *, count: int = 200, block_ms: int = 1000) -> int:
        client = self._redis_factory()
        self._ensure_group(client)
        batches = client.xreadgroup(
            self.group_name,
            self.consumer_name,
            {self.stream_key: ">"},
            count=int(count),
            block=int(block_ms),
        )
        if not batches:
            return 0

        grouped: dict[str, list[tuple[str, dict[str, Any]]]] = {}
        ack_ids: list[Any] = []
        for _stream, entries in batches:
            for entry_id, raw_fields in entries:
                fields = _decode_stream_fields(raw_fields)
                table = str(fields.get("table") or "").strip()
                node_uuid = str(fields.get("node_uuid") or "").strip()
                try:
                    payload = json.loads(fields.get("payload") or "{}")
                except (TypeError, ValueError):
                    ack_ids.append(entry_id)
                    continue
                if table in FALLBACK_TABLE_HANDLERS and isinstance(payload, dict):
                    grouped.setdefault(table, []).append((node_uuid, payload))
                ack_ids.append(entry_id)

        inserted = 0
        if grouped:
            with transaction.atomic():
                for table, items in grouped.items():
                    inserted += FALLBACK_TABLE_HANDLERS[table](items)
        if ack_ids:
            client.xack(self.stream_key, self.group_name, *ack_ids)
        return inserted

    def run(self, stop_event: threading.Event | None = None) -> None:
        stop_flag = stop_event or self._stop_event
        backoff = 1.0
        Log.info(f"[TelemetryFallback] Stream 消费者启动 stream={self.stream_key} consumer={self.consumer_name}")
        while not stop_flag.is_set():
            try:
                self.run_once(count=200, block_ms=1000)
                backoff = 1.0
            except Exception as exc:
                Log.warning(f"[TelemetryFallback] 读取 Redis Stream 异常，{backoff:.1f}s 后重试: {exc}")
                stop_flag.wait(backoff)
                backoff = min(backoff * 2, 15.0)
        Log.info("[TelemetryFallback] Stream 消费者已停止")
