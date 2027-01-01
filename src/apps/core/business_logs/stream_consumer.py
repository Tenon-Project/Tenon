"""独立业务日志 Redis Stream 消费者（sm:gateway:logs:v1 / log-writers-v1）。"""
from __future__ import annotations

from collections import defaultdict
import json
import os
import socket
import threading
import time
from typing import Any

from src.apps.core.business_logs.contracts import LogEventV1, LogScope
from src.apps.core.business_logs.recovery import run_backfill_once
from src.apps.core.business_logs.service import BusinessLogService
from src.util.cache_keys import (
    CACHE_GROUP_BUSINESS_LOGS,
    CACHE_STREAM_BUSINESS_LOGS,
    CACHE_STREAM_BUSINESS_LOGS_DLQ,
)
from src.util.logger import Log
from src.util.redis_client import get_redis_client

BATCH_COUNT = 256
BLOCK_MS = 100
IDLE_BACKFILL_INTERVAL_S = 2.0


class BusinessLogStreamConsumer:
    """复用现有 Worker 进程的独立日志消费通道。

    - 仅在适配器确认或主库暂存事务提交后 XACK。
    - 非法载荷隔离至死信流（sm:gateway:logs:v1:dlq）后 XACK，避免忙重试。
    - 空闲间隔驱动一次待补写回收（run_backfill_once）。
    """

    def __init__(self, *, service: BusinessLogService | None = None) -> None:
        self._stop_event = threading.Event()
        self._service = service or BusinessLogService()
        self._consumer_name = f"log-worker-{socket.gethostname()}-{os.getpid()}"
        self._last_backfill = 0.0
        self._claim_cursor = "0-0"

    def stop(self) -> None:
        """幂等通知消费者停止领取新消息并退出。"""
        self._stop_event.set()

    def _ensure_group(self, client: Any) -> None:
        try:
            client.xgroup_create(
                CACHE_STREAM_BUSINESS_LOGS,
                CACHE_GROUP_BUSINESS_LOGS,
                id="0",
                mkstream=True,
            )
        except Exception as exc:
            if "BUSYGROUP" not in str(exc):
                raise

    @staticmethod
    def _finish(client, msg_id):
        with client.pipeline(transaction=True) as pipe:
            pipe.xack(CACHE_STREAM_BUSINESS_LOGS, CACHE_GROUP_BUSINESS_LOGS, msg_id)
            pipe.xdel(CACHE_STREAM_BUSINESS_LOGS, msg_id)
            pipe.execute()

    def recover_pending(self, client):
        result = client.xautoclaim(
            CACHE_STREAM_BUSINESS_LOGS, CACHE_GROUP_BUSINESS_LOGS, self._consumer_name,
            min_idle_time=60000, start_id=self._claim_cursor, count=BATCH_COUNT,
        )
        self._claim_cursor = result[0]
        return self.process_entries(client, result[1]) if result[1] else 0

    def _quarantine(self, client: Any, msg_id: str, fields: dict[str, Any], reason: str) -> None:
        try:
            client.xadd(
                CACHE_STREAM_BUSINESS_LOGS_DLQ,
                {
                    "source_id": str(msg_id),
                    "reason": reason[:128],
                    "raw_owner": str(fields.get("owner", ""))[:96],
                    "raw_kind": str(fields.get("kind", ""))[:96],
                },
                maxlen=1000,
                approximate=True,
            )
            self._finish(client, msg_id)
        except Exception as exc:
            Log.warning(f"[BusinessLogs] quarantine failed id={msg_id}: {type(exc).__name__}")

    def process_entries(self, client: Any, entries: list[tuple[str, dict[str, Any]]]) -> int:
        """批量处理一组流条目并返回成功 XACK 数量。"""
        grouped: dict[tuple[str, str], list[tuple[str, LogEventV1]]] = defaultdict(list)
        acked = 0
        for msg_id, raw_fields in entries:
            fields = {
                (k.decode("utf-8") if isinstance(k, bytes) else str(k)): (
                    v.decode("utf-8") if isinstance(v, bytes) else v
                )
                for k, v in raw_fields.items()
            }
            payload_raw = fields.get("payload")
            if not payload_raw:
                self._quarantine(client, msg_id, fields, "missing_payload")
                continue
            if fields.get("event_type") == "node.business_log_output":
                try:
                    from src.apps.node_manager.workers.gateway_plugin_async import dispatch_output_batch
                    dispatch_output_batch(fields["node_uuid"], json.loads(payload_raw))
                except (KeyError, ValueError, TypeError):
                    self._quarantine(client, msg_id, fields, "invalid_output_batch")
                except Exception as exc:
                    Log.warning("[BusinessLogs] node batch deferred: {}", type(exc).__name__)
                else:
                    self._finish(client, msg_id)
                    acked += 1
                continue
            try:
                ev = LogEventV1.from_envelope_dict(json.loads(payload_raw))
            except Exception:
                self._quarantine(client, msg_id, fields, "invalid_envelope")
                continue
            grouped[(ev.owner, ev.scope_id)].append((msg_id, ev))

        for (owner, scope_id), items in grouped.items():
            scope = LogScope(owner=owner, scope_id=scope_id, is_system=True)
            events = [ev for _, ev in items]
            try:
                res = self._service.append_batch(scope, events, prefer_queue=False, fallback_to_staging=True)
            except Exception as exc:
                Log.warning(f"[BusinessLogs] batch write failed owner={owner}: {type(exc).__name__}")
                continue
            for (msg_id, _), item in zip(items, res.items):
                if item.status in {"accepted", "duplicate", "staged", "deleted"}:
                    self._finish(client, msg_id)
                    acked += 1
                elif item.status == "conflict" or not item.retryable:
                    self._quarantine(client, msg_id, {"owner": owner, "kind": events[0].kind}, item.error_code or item.status)
        return acked

    def run(self) -> None:
        """主消费循环。"""
        while not self._stop_event.is_set():
            client = None
            try:
                client = get_redis_client()
                if client is None:
                    self._stop_event.wait(1.0)
                    continue
                self._ensure_group(client)
                resp = client.xreadgroup(
                    CACHE_GROUP_BUSINESS_LOGS,
                    self._consumer_name,
                    {CACHE_STREAM_BUSINESS_LOGS: ">"},
                    count=BATCH_COUNT,
                    block=BLOCK_MS,
                )
                if resp:
                    for _, messages in resp:
                        if messages:
                            self.process_entries(client, messages)
            except Exception as exc:
                Log.warning(f"[BusinessLogs] consumer loop error: {type(exc).__name__}")
                self._stop_event.wait(1.0)

            now_mono = time.monotonic()
            if now_mono - self._last_backfill >= IDLE_BACKFILL_INTERVAL_S:
                self._last_backfill = now_mono
                try:
                    run_backfill_once()
                except Exception as exc:
                    Log.warning(f"[BusinessLogs] backfill error: {type(exc).__name__}")
                if client is not None:
                    try:
                        self.recover_pending(client)
                    except Exception as exc:
                        Log.warning(f"[BusinessLogs] pending recovery failed: {type(exc).__name__}")
