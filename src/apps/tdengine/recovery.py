"""TDengine 降级表回迁。

TDengine 恢复后，把降级期内写入主库的 6 族遥测数据按原时间戳重放回
TDengine（同 ts 覆盖，幂等），成功后删除降级行。由调度任务
``tdengine.recovery_migrate`` 周期调用，也可手工执行管理命令
``migrate_fallback_to_tdengine``。

未配置 TDengine 时（主库常驻模式）不执行回迁，数据保留策略由
``tdengine.retention`` 任务按 ``TDENGINE_KEEP_DAYS`` 清理。
"""

from __future__ import annotations

import asyncio
from dataclasses import dataclass
from uuid import UUID
import time

from django.db.models import Model

from django.db.models import Model

from src.apps.tdengine import degradation, fallback
from src.apps.tdengine.fallback import iter_batched
from src.apps.tdengine.models import (
    TelemetryAcceleratorProcess,
    TelemetryAcceleratorUsage,
    TelemetryCpuCoreUsage,
    TelemetryNetworkUsage,
    TelemetryNodeUsage,
    TelemetryPluginMetric,
)
from src.apps.tdengine.query import TDengineQuery, _is_connection_failure
from src.util.logger import Log

# 每轮回迁每族行数上限：单轮有界，避免回迁拖垮调度线程或 TDengine。
DEFAULT_BATCH_SIZE = 2000
RECOVERY_JOB_TIMEOUT = 45
SCHEDULED_BATCH_SIZE = 200
SCHEDULED_RECOVERY_TIMEOUT = 12


@dataclass(frozen=True)
class FamilyMigrationResult:
    """一族数据的回迁结果。"""

    family: str
    read: int
    written: int
    failed: int
    quarantined: int = 0


def _family_models() -> dict:
    """回迁族与模型的映射（顺序仅影响处理次序）。

    Returns:
        遥测族名称到对应降级 ORM 模型类的字典。
    """
    from src.apps.tdengine.models import TelemetryNodeDiskHealth

    return {
        "node_usage": TelemetryNodeUsage,
        "cpu_core": TelemetryCpuCoreUsage,
        "network": TelemetryNetworkUsage,
        "accelerator": TelemetryAcceleratorUsage,
        "accelerator_process": TelemetryAcceleratorProcess,
        "plugin_metric": TelemetryPluginMetric,
        "disk_health": TelemetryNodeDiskHealth,
    }


async def _replay_node_usage_batch(rows) -> list[int]:
    """按原 ts 重放整批节点遥测（含 cpu_core / network / accelerator）。

    TDengine 的 ``write_node_usage_batch`` 不直接接受毫秒 ts，这里用
    ``write_node_usage`` 等单族接口并附显式时间戳。同 ts 多族数据属于
    同一采样时刻，逐行重放即可。

    Args:
        rows: 待回放的节点使用率降级行集合。

    Returns:
        list[int]: **成功回放的行 id**。必须按 id 精确删除，不能用
        "成功条数"去切前缀——部分失败时前缀会错位，删掉失败行、留下
        成功行，下一轮再回放一次已成功的行。
    """
    succeeded: list[int] = []
    for row in rows:
        ok = await TDengineQuery.write_node_usage(
            node_uuid=row.node_uuid,
            cpu_usage=row.cpu_usage,
            memory_used=row.memory_used,
            swap_used=row.swap_used,
            disk_io_read=row.disk_io_read,
            disk_io_write=row.disk_io_write,
            loadavg_1m=row.loadavg_1m,
            loadavg_5m=row.loadavg_5m,
            loadavg_15m=row.loadavg_15m,
            timestamp=_ms_to_datetime(row.ts),
            allow_fallback=False,
        )
        if ok:
            succeeded.append(row.id)
    return succeeded


async def _replay_cpu_core(rows) -> list[int]:
    """按原时间戳逐行重放每核 CPU 使用率降级行。

    Args:
        rows: 待回放的 CPU 核心降级行集合。

    Returns:
        成功回放的降级行 ID 列表。
    """
    succeeded: list[int] = []
    for row in rows:
        ok = await TDengineQuery.write_cpu_core_usage(
            node_uuid=row.node_uuid,
            core_index=row.core_index,
            usage=row.usage,
            timestamp=_ms_to_datetime(row.ts),
            allow_fallback=False,
        )
        if ok:
            succeeded.append(row.id)
    return succeeded


async def _replay_network(rows) -> list[int]:
    """按原时间戳逐行重放网卡流量降级行。

    Args:
        rows: 待回放的网络流量降级行集合。

    Returns:
        成功回放的降级行 ID 列表。
    """
    succeeded: list[int] = []
    for row in rows:
        ok = await TDengineQuery.write_network_usage(
            node_uuid=row.node_uuid,
            port_name=row.port_name,
            bytes_sent=row.bytes_sent,
            bytes_recv=row.bytes_recv,
            timestamp=_ms_to_datetime(row.ts),
            allow_fallback=False,
        )
        if ok:
            succeeded.append(row.id)
    return succeeded


async def _replay_accelerator(rows) -> list[int]:
    """按原时间戳逐行重放加速器指标降级行，不覆盖主使用率行。

    Args:
        rows: 待回放的加速器降级行集合。

    Returns:
        成功回放的降级行 ID 列表。
    """
    succeeded: list[int] = []
    for row in rows:
        ok = await TDengineQuery.write_node_usage_batch(
            node_uuid=row.node_uuid,
            cpu_usage=0,
            memory_used=0,
            swap_used=0,
            disk_io_read=0,
            disk_io_write=0,
            loadavg_1m=0.0,
            loadavg_5m=0.0,
            loadavg_15m=0.0,
            cpu_cores=[],
            network_io={},
            accelerators=[{
                "id": row.accelerator_id,
                "type": row.accelerator_type,
                "vendor": row.vendor,
                "name": row.name,
                "index": row.device_index,
                "usage": row.usage,
                "memory": {
                    "total": row.memory_total,
                    "used": row.memory_used,
                    "usage": row.memory_usage,
                },
                "temperature": row.temperature,
                "power": row.power,
            }],
            timestamp=_ms_to_datetime(row.ts),
            allow_fallback=False,
            # 只回放 accelerator 族：TDengine 同 ts INSERT 覆盖整行，
            # 用零值 usage 回放会把该时刻真实的 CPU/内存/负载写成 0。
            write_usage_row=False,
        )
        if ok:
            succeeded.append(row.id)
    return succeeded


async def _replay_accelerator_process(rows) -> list[int]:
    """按 node_uuid 分组重放按进程加速器采样。

    Args:
        rows: 待回放的按进程加速器降级行集合。

    Returns:
        list[int]: 成功回放的行 id（按批返回条数映射回该节点的原始行，
        因为 TDengine 侧对同一 node 的批写入是按样本逐条处理的）。
    """
    grouped: dict[str, list] = {}
    for row in rows:
        grouped.setdefault(row.node_uuid, []).append(row)

    succeeded: list[int] = []
    for node_uuid, node_rows in grouped.items():
        samples = [
            {
                "accelerator_id": row.accelerator_id,
                "pid": row.pid,
                "container_id": row.container_id,
                "process_start_time_ns": row.process_start_time_ns,
                "ts": row.ts,
                "gpu_mem_used_bytes": row.gpu_mem_used_bytes,
                "sm_util_pct": row.sm_util_pct,
                "enc_util_pct": row.enc_util_pct,
                "dec_util_pct": row.dec_util_pct,
                "job_id_hint": row.job_id_hint,
            }
            for row in node_rows
        ]
        written = await TDengineQuery.write_accelerator_process_batch(
            node_uuid, samples, allow_fallback=False,
        )
        # 批写入返回成功条数；只有整批成功才标记该节点的所有行为已回迁，
        # 部分成功时保守保留全部（下一轮按 (node,ts,pid) 幂等覆盖）。
        if written >= len(samples):
            succeeded.extend(row.id for row in node_rows)
    return succeeded


async def _replay_plugin_metric(rows) -> list[int]:
    """重放插件指标。

    Args:
        rows: 待回放的插件指标降级行集合。

    Returns:
        list[int]: 成功回放的行 id。逐条判定（``write_plugin_metric`` 单条
        返回 bool），避免按批计数错位。
    """
    succeeded: list[int] = []
    for row in rows:
        ok = await TDengineQuery.write_plugin_metric(
            plugin_id=row.plugin_id,
            project_id=row.project_id,
            stream=row.stream,
            entity_id=row.entity_id,
            metric_name=row.metric_name,
            sequence=row.sequence,
            numeric_value=row.numeric_value,
            source=row.source,
            partition=row.partition,
            timestamp_ms=row.ts,
            allow_fallback=False,
        )
        if ok:
            succeeded.append(row.id)
    return succeeded


async def _replay_disk_health(rows) -> list[int]:
    """重放磁盘健康采样。

    逐条判定成功：``write_disk_health_samples`` 返回整批 bool，按批计数会在
    部分失败时错位删除。这里按设备逐条重放并附原时间戳。

    Args:
        rows: 待回放的磁盘健康降级行集合。

    Returns:
        list[int]: 成功回放的行 id。
    """
    succeeded: list[int] = []
    for row in rows:
        ok = await TDengineQuery.write_disk_health_samples(
            row.node_uuid,
            [{
                "device_fingerprint": row.device_fingerprint,
                "temperature_c": row.temperature_c,
                "wear_level_percent": row.wear_level_percent,
                "power_on_hours": row.power_on_hours,
                "reallocated_sectors": row.reallocated_sectors,
                "status_code": row.status_code,
            }],
            _ms_to_datetime(row.ts),
            allow_fallback=False,
        )
        if ok:
            succeeded.append(row.id)
    return succeeded


_REPLAYERS = {
    "node_usage": _replay_node_usage_batch,
    "cpu_core": _replay_cpu_core,
    "network": _replay_network,
    "accelerator": _replay_accelerator,
    "accelerator_process": _replay_accelerator_process,
    "plugin_metric": _replay_plugin_metric,
    "disk_health": _replay_disk_health,
}


def _ms_to_datetime(ms: int):
    """毫秒时间戳转 aware datetime（UTC），供写入接口附显式时间。

    Args:
        ms: Unix 毫秒时间戳。

    Returns:
        带 UTC 时区的 ``datetime`` 对象。
    """
    from datetime import datetime, timezone

    return datetime.fromtimestamp(int(ms) / 1000, tz=timezone.utc)


async def _replay_rows_individually(family: str, chunk) -> set[int]:
    """整批回迁失败后逐行重放，隔离单条坏数据。

    一批里只要有一行无法回迁（典型是非 UUID 的 ``node_uuid``）就会让整批抛错；
    若直接跳过整批，同批合法行会永久滞留在降级表。这里逐行重试，只把真正
    写不进 TDengine 的行留在表里等下一轮。

    Args:
        family: 遥测族标识。
        chunk: 该批降级行。

    Returns:
        成功回迁（可安全删除）的主键集合。
    """
    succeeded: set[int] = set()
    replayer = _REPLAYERS[family]
    for row in chunk:
        try:
            replayed = set(await replayer([row]))
        except Exception as exc:
            Log.warning(f"TDengine 回迁 {family} 单行失败（保留该行） pk={row.pk}: {exc}")
            continue
        if row.pk in replayed:
            succeeded.add(row.pk)
    return succeeded


def _quarantine_reason(family: str, row) -> str | None:
    """返回降级行的不可回迁原因；``None`` 表示可以尝试回放。

    这些行如果继续留在待回迁队列，每轮恢复都会重复失败；必须隔离而不是
    让单条脏数据永久占据批次。

    Args:
        family: 遥测族标识。
        row: 降级表 ORM 行实例。

    Returns:
        隔离原因字符串；行合法可尝试回放时返回 None。
    """
    if family != "plugin_metric":
        node_uuid = str(row.node_uuid or "").strip()
        if not node_uuid:
            return "empty_node_uuid"
        try:
            UUID(node_uuid)
        except ValueError:
            return "invalid_node_uuid"
    if type(row.ts) is not int or row.ts <= 0:
        return "invalid_ts"
    if family == "network" and not str(row.port_name or "").strip():
        return "empty_port_name"
    if family == "disk_health" and not str(row.device_fingerprint or "").strip():
        return "empty_device_fingerprint"
    if family in ("accelerator", "accelerator_process") and not str(row.accelerator_id or "").strip():
        return "empty_accelerator_id"
    if family == "accelerator_process":
        if row.pid <= 0 or row.process_start_time_ns <= 0:
            return "invalid_process_identity"
    if family == "plugin_metric":
        for value in (row.plugin_id, row.project_id, row.stream, row.entity_id, row.metric_name):
            if not str(value or "").strip():
                return "empty_plugin_metric_identity"
    return None


async def migrate_pending(batch_size: int = DEFAULT_BATCH_SIZE, *, dry_run: bool = False,
                          family_offset: int = 0) -> list[FamilyMigrationResult]:
    """回迁全部族的待回迁行；返回各族结果。

    任一回放失败（TDengine 再次不可用）时该行保持未标记，下轮重试；已成功
    行按 **id 精确删除**，避免降级表无限增长。

    注意：不能用"成功条数"去切 ``rows[:written]`` 当删除列表——部分失败时
    前缀会错位，把失败的 pending 行删掉（永久丢数据）、却把成功的行留在
    表里（下轮重复回放）。

    Args:
        batch_size: 每族每轮处理的行数上限。
        dry_run: 只统计不写入。

    Returns:
        list[FamilyMigrationResult]: 每族的读取/写入/失败条数。
    """
    from asgiref.sync import sync_to_async

    if not degradation.is_tdengine_enabled():
        return []
    results: list[FamilyMigrationResult] = []
    connection_lost = False
    families = tuple(_family_models().items())
    offset = family_offset % len(families)
    for family, model in (*families[offset:], *families[:offset]):
        fetched = await sync_to_async(lambda m=model: list(fallback.pending_batch(m, batch_size)))()
        if not fetched:
            continue
        total_read = len(fetched)
        poison: list[tuple[Model, str]] = []
        rows = []
        for row in fetched:
            reason = _quarantine_reason(family, row)
            if reason:
                poison.append((row, reason))
            else:
                rows.append(row)
        if dry_run:
            results.append(FamilyMigrationResult(family, total_read, 0, 0))
            continue
        quarantined = 0
        if poison:
            quarantined = await sync_to_async(fallback.quarantine_rows)(model, family, poison)
            reasons = ", ".join(sorted({reason for _row, reason in poison}))
            Log.warning(
                f"TDengine 回迁 {family} 隔离 {quarantined} 条不可回迁降级行: {reasons}"
            )
        if connection_lost:
            results.append(FamilyMigrationResult(family, total_read, 0, len(rows), quarantined))
            continue
        written = 0
        for chunk in iter_batched(rows, 50):
            try:
                succeeded = set(await _REPLAYERS[family](chunk))
            except Exception as exc:
                Log.warning(f"TDengine 回迁 {family} 失败（保留降级行下轮重试）: {exc}")
                if _is_connection_failure(exc):
                    degradation.mark_degraded(f"TDengine 回迁连接中断: {exc}")
                    connection_lost = True
                    break
                # 整批失败时逐行重放：单条坏数据不得阻塞同批其他合法行的回迁，
                # 否则一批里只要有一行非法就永远迁不走（实测一条脏 node_uuid
                # 让后续合法行连续多轮被判失败）。
                succeeded = await _replay_rows_individually(family, chunk)
                if not succeeded:
                    continue
            written += await sync_to_async(fallback.delete_migrated)(model, [row for row in chunk if row.pk in succeeded])
        results.append(
            FamilyMigrationResult(
                family, total_read, written, len(rows) - written, quarantined,
            ),
        )
    return results


async def recover_batch(batch_size: int = DEFAULT_BATCH_SIZE, *, timeout: int = RECOVERY_JOB_TIMEOUT,
                        family_offset: int = 0) -> list[FamilyMigrationResult] | None:
    """在同一调度锁租期内完成探测和一轮回迁。

    Args:
        batch_size: 每族每轮处理的行数上限。

    Returns:
        各族回迁结果列表；TDengine 探测仍不可用时返回 None。
    """
    from src.apps.tdengine.client import tdengine_client

    async with asyncio.timeout(timeout):
        if degradation.current_mode().degraded:
            if not await tdengine_client.health_check():
                degradation.refresh_degraded_ttl()
                return None
            degradation.mark_ok()
        return await migrate_pending(batch_size, family_offset=family_offset)


def run_recovery_job() -> dict:
    """调度任务入口：探测恢复并执行有界回迁。

    Returns:
        包含执行状态及各族已回迁/隔离/失败统计的字典。
    """
    if not degradation.is_tdengine_enabled():
        return {"status": "unconfigured"}
    try:
        # Rotate the first family each minute so an exhausted time budget cannot
        # permanently starve later families. Manual migration retains its own budget.
        results = asyncio.run(recover_batch(
            SCHEDULED_BATCH_SIZE, timeout=SCHEDULED_RECOVERY_TIMEOUT,
            family_offset=int(time.time() // 60),
        ))
    except Exception as exc:
        degradation.refresh_degraded_ttl()
        Log.warning(f"TDengine 回迁任务失败: {exc}")
        return {"status": "error", "error": str(exc)}
    if results is None:
        return {"status": "degraded"}
    return {
        "status": "partial" if any(result.failed or result.quarantined for result in results) else "ok",
        "migrated": {r.family: r.written for r in results},
        "quarantined": {r.family: r.quarantined for r in results if r.quarantined},
        "failed": {r.family: r.failed for r in results if r.failed},
    }


def run_retention_job() -> dict:
    """保留期清理任务：仅未配置 TDengine（主库常驻）时清理降级表。

    Returns:
        包含任务状态及删除行数（未跳过时）的字典。
    """
    from src.apps.tdengine.config import get_tdengine_config

    if degradation.is_tdengine_enabled():
        return {"status": "skipped"}
    keep_days = int(get_tdengine_config().get("keep_days") or 180)
    deleted = 0
    for model in _family_models().values():
        deleted += fallback.purge_older_than(model, keep_days)
    return {"status": "ok", "deleted": deleted}


def _retention_keep_days() -> int:
    """读取保留天数（独立函数便于测试替换配置来源）。

    Returns:
        降级表数据保留天数。
    """
    from src.apps.tdengine.config import get_tdengine_config

    return int(get_tdengine_config().get("keep_days") or 180)
