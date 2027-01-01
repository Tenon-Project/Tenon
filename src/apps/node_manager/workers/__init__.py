"""``node_manager`` 网关 Redis Stream 消费者与后台 RPC 任务。"""
from __future__ import annotations

import os
import threading

from src.apps.node_manager.workers.gateway_async_handlers import (
    ASYNC_PAYLOAD_HANDLERS,
    dispatch_async_node_event,
)
from src.apps.node_manager.workers.gateway_events import (
    GATEWAY_EVENT_HANDLERS,
    GatewayEventsConsumer,
)
from src.apps.node_manager.workers.telemetry_fallback import (
    FALLBACK_TABLE_HANDLERS,
    TelemetryFallbackConsumer,
)
from src.apps.core.business_logs.migration_service import MigrationConsumer
from src.apps.core.business_logs.stream_consumer import BusinessLogStreamConsumer


def start_gateway_stream_consumers() -> tuple[list[object], list[threading.Thread]]:
    """启动网关事件与降级遥测 Redis Stream 消费者线程（仅在 Worker/Embedded 运行器调用）。"""
    if os.getenv("TENON_DISABLE_GATEWAY_STREAM_WORKERS", "").strip() in {"1", "true", "yes"}:
        return [], []
    consumers: list[object] = [
        GatewayEventsConsumer(),
        TelemetryFallbackConsumer(),
        BusinessLogStreamConsumer(),
        MigrationConsumer(),
    ]
    threads: list[threading.Thread] = []
    names = (
        "gateway-events-consumer",
        "telemetry-fallback-consumer",
        "business-logs-consumer",
        "business-log-migrations",
    )
    for idx, consumer in enumerate(consumers):
        name = names[idx] if idx < len(names) else f"gateway-consumer-{idx}"
        t = threading.Thread(target=consumer.run, name=name, daemon=True)
        t.start()
        threads.append(t)
    return consumers, threads


def stop_gateway_stream_consumers(
    consumers: list[object],
    threads: list[threading.Thread],
    *,
    join: bool = False,
    timeout: float | None = None,
) -> None:
    """停止全部网关 Stream 消费者，可选等待消费线程退出。

    Args:
        consumers: 待停止的消费者列表。
        threads: 消费者线程列表。
        join: 是否等待线程退出。
        timeout: 每个线程的最长等待秒数，None 表示无限等待。
    """
    for consumer in consumers:
        try:
            consumer.stop()
        except Exception:
            pass
    if join:
        for t in threads:
            t.join(timeout=timeout)


__all__ = [
    "ASYNC_PAYLOAD_HANDLERS",
    "FALLBACK_TABLE_HANDLERS",
    "GATEWAY_EVENT_HANDLERS",
    "GatewayEventsConsumer",
    "TelemetryFallbackConsumer",
    "BusinessLogStreamConsumer",
    "dispatch_async_node_event",
    "start_gateway_stream_consumers",
    "stop_gateway_stream_consumers",
]
