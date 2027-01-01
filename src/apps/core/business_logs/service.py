"""通用业务日志存储统一服务门面。"""
from __future__ import annotations

from datetime import datetime, timezone
import json
from collections import deque
from typing import Callable, Iterable, Sequence

from src.apps.core.business_logs.adapters.base import (
    AdapterUnavailableError,
    LogStorageAdapter,
    build_adapter,
)
from src.apps.core.business_logs.contracts import (
    AggregateBucket,
    BatchItemResult,
    BatchResult,
    Coverage,
    HealthStatus,
    LogContext,
    LogDeletionSelector,
    LogEventV1,
    LogPage,
    LogQueryFilter,
    LogScope,
    SearchPage,
)
from src.apps.core.business_logs.deletion import (
    active_deletion_rules,
    create_deletion_rule,
    event_is_deleted,
)
from src.apps.core.business_logs.query_engine import aggregate_merged, query_merged
from src.apps.core.business_logs.routing import RoutingSnapshot, get_routing_snapshot
from src.apps.core.business_logs.staging import pending_summary, stage_events_atomic
from src.apps.core.business_logs.text_search import search_events_literal
from src.util.cache_keys import CACHE_STREAM_BUSINESS_LOGS
from src.util.logger import Log

MAX_REDIS_STREAM_BYTES = 16 * 1024 * 1024


class BusinessLogService:
    """业务模块与插件 SDK 共用的中性日志服务。"""

    def __init__(
        self,
        *,
        adapter_factory: Callable[[RoutingSnapshot], LogStorageAdapter] | None = None,
        redis_client_getter: Callable[[], object] | None = None,
    ) -> None:
        self._adapter_factory = adapter_factory
        self._redis_client_getter = redis_client_getter

    def _adapter(self, routing: RoutingSnapshot) -> LogStorageAdapter:
        if self._adapter_factory is not None:
            return self._adapter_factory(routing)
        return build_adapter(routing.profile)

    def _enqueue_stream(self, events: Sequence[LogEventV1]) -> bool:
        try:
            if self._redis_client_getter is not None:
                client = self._redis_client_getter()
            else:
                from src.util.redis_client import get_redis_client
                client = get_redis_client()
            if client is None:
                return False
            for ev in events:
                payload = json.dumps(ev.to_envelope_dict(), ensure_ascii=False, separators=(",", ":"))
                client.xadd(  # type: ignore[union-attr]
                    CACHE_STREAM_BUSINESS_LOGS,
                    {
                        "owner": ev.owner,
                        "scope_id": ev.scope_id,
                        "kind": ev.kind,
                        "execution_id": ev.execution_id or "",
                        "payload": payload,
                    },
                )
            return True
        except Exception as exc:
            Log.warning(f"[BusinessLogs] Redis stream enqueue failed, falling back to DB staging: {type(exc).__name__}")
            return False

    def append_batch(
        self,
        scope: LogScope,
        events: Sequence[LogEventV1],
        *,
        prefer_queue: bool = False,
        fallback_to_staging: bool = True,
    ) -> BatchResult:
        """批量写入业务日志。

        - 所有事件必须匹配可信 ``scope.owner`` 与 ``scope.scope_id``。
        - 已命中全局删除规则的事件直接标记 ``deleted``，不得复活。
        - ``prefer_queue=True`` 时优先入独立 Redis Stream，失败则降级暂存主库。
        - 直写模式下：后端正常响应返回 ``accepted``/``duplicate``；不可用/超时且允许降级则转主库 ``staged``。
        """
        if not events:
            routing = get_routing_snapshot()
            return BatchResult(items=(), backend_epoch=routing.epoch, driver=routing.profile.driver)

        for ev in events:
            if not scope.permits(ev):
                raise PermissionError("event owner/scope_id does not match trusted LogScope")

        routing = get_routing_snapshot()
        rules = active_deletion_rules(scope.owner, scope.scope_id)

        results: dict[int, BatchItemResult] = {}
        live_entries: list[tuple[int, LogEventV1]] = []
        for idx, ev in enumerate(events):
            if event_is_deleted(ev, rules):
                results[idx] = BatchItemResult(ev.event_id, "deleted")
            else:
                live_entries.append((idx, ev))

        if not live_entries:
            return BatchResult(
                items=tuple(results[i] for i in range(len(events))),
                backend_epoch=routing.epoch,
                driver=routing.profile.driver,
            )

        live_events = [ev for _, ev in live_entries]
        if prefer_queue:
            if self._enqueue_stream(live_events):
                for idx, ev in live_entries:
                    results[idx] = BatchItemResult(ev.event_id, "queued")
                return BatchResult(
                    items=tuple(results[i] for i in range(len(events))),
                    backend_epoch=routing.epoch,
                    driver=routing.profile.driver,
                )
            if fallback_to_staging:
                staged = stage_events_atomic(
                    live_events,
                    target_epoch=routing.epoch,
                    reason="redis_unavailable",
                )
                for (idx, _), item in zip(live_entries, staged):
                    results[idx] = item
                return BatchResult(
                    items=tuple(results[i] for i in range(len(events))),
                    backend_epoch=routing.epoch,
                    driver=routing.profile.driver,
                )
            for idx, ev in live_entries:
                results[idx] = BatchItemResult(ev.event_id, "failed", error_code="REDIS_UNAVAILABLE", retryable=True)
            return BatchResult(
                items=tuple(results[i] for i in range(len(events))),
                backend_epoch=routing.epoch,
                driver=routing.profile.driver,
            )

        adapter = self._adapter(routing)
        try:
            write_res = adapter.write_batch(live_events, epoch=routing.epoch)
        except AdapterUnavailableError as exc:
            if not fallback_to_staging:
                for idx, ev in live_entries:
                    results[idx] = BatchItemResult(ev.event_id, "failed", error_code=exc.code, retryable=True)
            else:
                staged = stage_events_atomic(
                    live_events,
                    target_epoch=routing.epoch,
                    reason="backend_unavailable",
                    last_error_code=exc.code,
                )
                for (idx, _), item in zip(live_entries, staged):
                    results[idx] = item
            return BatchResult(
                items=tuple(results[i] for i in range(len(events))),
                backend_epoch=routing.epoch,
                driver=routing.profile.driver,
            )

        to_stage: list[tuple[int, LogEventV1, str]] = []
        for (idx, ev), item in zip(live_entries, write_res.items):
            if item.status == "failed" and item.retryable and fallback_to_staging:
                to_stage.append((idx, ev, item.error_code or "WRITE_FAILED"))
            else:
                results[idx] = item

        if to_stage:
            groups = {}
            for entry in to_stage:
                groups.setdefault(entry[2], []).append(entry)
            for code, group in groups.items():
                staged = stage_events_atomic([e for _, e, _ in group], target_epoch=routing.epoch,
                                             reason="write_failed", last_error_code=code)
                for (idx, _, _), item in zip(group, staged):
                    results[idx] = item

        return BatchResult(
            items=tuple(results[i] for i in range(len(events))),
            backend_epoch=routing.epoch,
            driver=routing.profile.driver,
        )

    def query(
        self,
        scope: LogScope,
        query_filter: LogQueryFilter,
        *,
        cursor: str | None = None,
        limit: int = 100,
    ) -> LogPage:
        return query_merged(
            scope,
            query_filter,
            limit=limit,
            cursor_token=cursor,
            adapter_factory=self._adapter_factory,
        )

    def context(
        self,
        scope: LogScope,
        *,
        execution_id: str,
        stream: str | None,
        byte_start: int,
        before: int = 20,
        after: int = 20,
    ) -> LogContext:
        routing = get_routing_snapshot()
        rules = active_deletion_rules(scope.owner, scope.scope_id)
        qf = LogQueryFilter(
            execution_id=execution_id,
            stream=stream,
            direction="newer",
            include_body=True,
        )
        history = deque(maxlen=max(0, before))
        found = []
        coverage = "complete"
        for page in self._pages(scope, qf):
            coverage = page.coverage
            for ev in page.items:
                start = ev.stored_offset or 0
                if not found and not start <= byte_start < start + max(1, ev.byte_len):
                    history.append(ev)
                    continue
                found.append(ev)
                if len(found) > after:
                    break
            if len(found) > after:
                break
        return LogContext(
            items=tuple(history) + tuple(found) if found else (),
            coverage=coverage,
            backend_epoch=routing.epoch,
        )

    def _pages(self, scope: LogScope, qf: LogQueryFilter, size: int = 500):
        cursor = None
        while True:
            page = self.query(scope, qf, cursor=cursor, limit=size)
            yield page
            if not page.has_more:
                return
            if not page.next_cursor or page.next_cursor == cursor:
                raise AdapterUnavailableError("CURSOR_STALLED", "日志分页未推进")
            cursor = page.next_cursor

    def search_execution(
        self,
        scope: LogScope,
        *,
        execution_id: str,
        keyword: str,
        stream: str | None = None,
        limit: int = 100,
        max_scanned_bytes: int = 64 * 1024 * 1024,
        accepted_before: datetime | None = None,
        seq_to: int | None = None,
        deadline: float | None = None,
    ) -> SearchPage:
        qf = LogQueryFilter(
            accepted_before=accepted_before, time_to=accepted_before, seq_to=seq_to,
            execution_id=execution_id,
            stream=stream,
            direction="newer",
            include_body=True,
        )
        coverage = "complete"

        exhausted = False
        def report_budget():
            nonlocal exhausted
            exhausted = True

        def events():
            nonlocal coverage
            for page in self._pages(scope, qf, size=16):
                if page.coverage != "complete":
                    coverage = page.coverage
                yield from page.items

        hits, scanned, truncated = search_events_literal(
            events(),
            keyword,
            stream=stream,
            limit=limit,
            max_scanned_bytes=max_scanned_bytes, deadline=deadline, on_budget_exhausted=report_budget,
        )
        return SearchPage(
            hits=tuple(hits), budget_exhausted=exhausted,
            next_cursor=None,
            coverage="partial" if truncated else coverage,
            scanned_bytes=scanned,
            total_bytes=None if truncated or coverage != "complete" else scanned,
            matched_count=len(hits),
            state="partial" if truncated or coverage != "complete" else "completed",
        )

    def aggregate(
        self,
        scope: LogScope,
        query_filter: LogQueryFilter,
        dimensions: Sequence[str],
    ) -> tuple[tuple[AggregateBucket, ...], Coverage]:
        return aggregate_merged(
            scope,
            query_filter,
            dimensions,
            adapter_factory=self._adapter_factory,
        )

    def export_stream(
        self,
        scope: LogScope,
        query_filter: LogQueryFilter,
        *,
        page_size: int = 500,
    ) -> Iterable[LogEventV1]:
        """按顺序流式导出授权且未删除的事件（每批重新校验删除规则）。"""
        for page in self._pages(scope, query_filter, page_size):
            if page.coverage != "complete":
                raise AdapterUnavailableError("INCOMPLETE_EXPORT", "日志覆盖范围不完整")
            rules = active_deletion_rules(scope.owner, scope.scope_id, query_filter.kinds or scope.kinds)
            for ev in page.items:
                if not event_is_deleted(ev, rules):
                    yield ev

    def delete_scope(
        self,
        scope: LogScope,
        selector: LogDeletionSelector,
        *,
        created_by: str,
    ) -> dict[str, object]:
        """先持久化全局逻辑删除规则，再尽力触发当前后端物理回收（不得把逻辑删除报告为物理清除）。"""
        rule = create_deletion_rule(scope, selector, created_by=created_by)
        routing = get_routing_snapshot()
        adapter = self._adapter(routing)
        physically_deleted = False
        affected = 0
        try:
            physically_deleted, affected = adapter.purge(scope, selector)
        except Exception as exc:
            Log.warning(f"[BusinessLogs] physical purge skipped after logical rule commit: {type(exc).__name__}")
        return {
            "rule_id": rule.id,
            "revision": rule.revision,
            "logically_deleted": True,
            "physically_deleted": physically_deleted,
            "affected_count": affected,
        }

    def health(self) -> HealthStatus:
        """读取路由、待补写积压和最近确认状态（不做同步外部探测阻塞请求）。"""
        routing = get_routing_snapshot()
        pending_count, pending_bytes, oldest = pending_summary()
        from .models import LogDelivery
        failures = LogDelivery.objects.filter(state__in=("pending","leased","quarantined")).exclude(last_error_code__isnull=True).exclude(last_error_code="")
        quarantined = LogDelivery.objects.filter(state="quarantined").count()
        # next_retry_at is scheduling order, not an external acceptance watermark.
        current_error = failures.order_by("-next_retry_at", "id").values_list("last_error_code", flat=True).first()
        read_state = "up" if routing.state != "degraded" else "degraded"
        if pending_count > 0 or quarantined:
            write_state = "recovering" if routing.state == "recovering" else "degraded"
        else:
            write_state = "up"
        return HealthStatus(
            epoch=routing.epoch,
            read_state=read_state,  # type: ignore[arg-type]
            write_state=write_state,  # type: ignore[arg-type]
            pending_count=pending_count,
            pending_bytes=pending_bytes,
            oldest_pending_at=oldest,
            last_error_code=current_error,
            quarantined_count=quarantined,
            confirmed_through=None,
        )
