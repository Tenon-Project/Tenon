"""业务日志存储适配器抽象协议与工厂。"""
from __future__ import annotations

from dataclasses import dataclass, replace
from datetime import datetime, timezone
from collections import defaultdict
import time
import os
from typing import Callable, Protocol, Sequence

from src.apps.core.business_logs.contracts import (
    AggregateBucket,
    BackendCapabilities,
    BatchResult,
    LogDeletionSelector,
    LogEventV1,
    LogQueryFilter,
    LogScope,
    ProbeResult,
)
from src.apps.core.business_logs.deletion import DeletionRuleSnapshot
from src.apps.core.business_logs.routing import ProfileSnapshot


class AdapterError(RuntimeError):
    """适配器错误（携带脱敏错误码与可重试标记）。"""

    def __init__(self, code: str, message: str, *, retryable: bool = False) -> None:
        super().__init__(message)
        self.code = code
        self.retryable = retryable


class AdapterUnavailableError(AdapterError):
    """外部存储不可用或超时（触发降级暂存）。"""

    def __init__(self, code: str = "BACKEND_UNAVAILABLE", message: str = "log backend unavailable") -> None:
        super().__init__(code, message, retryable=True)


@dataclass(frozen=True)
class AdapterQueryResult:
    """单后端查询候选页。"""

    events: tuple[LogEventV1, ...]
    has_more: bool = False
    partial: bool = False


CredentialResolver = Callable[[str | None], tuple[str, str] | None]


def default_credential_resolver(credential_ref: str | None) -> tuple[str, str] | None:
    """按受管引用解析凭证（禁止在配置表或日志中保存明文密钥）。

    支持格式：
    - ``env:USER_VAR:PASS_VAR`` 或 ``env:TOKEN_VAR``
    - ``secret:<name>`` 映射为环境变量 ``TENON_LOG_SECRET_<NAME>``（``user:pass`` 或 token）
    """
    if not credential_ref:
        return None
    ref = credential_ref.strip()
    if ref.startswith("env:"):
        parts = ref[4:].split(":", 1)
        if len(parts) == 2:
            user = os.getenv(parts[0], "")
            password = os.getenv(parts[1], "")
            return (user, password) if (user or password) else None
        token = os.getenv(parts[0], "")
        return ("", token) if token else None
    if ref.startswith("secret:"):
        name = ref[7:].upper().replace("-", "_").replace(".", "_")
        raw = os.getenv(f"TENON_LOG_SECRET_{name}", "")
        if not raw:
            return None
        if ":" in raw:
            user, password = raw.split(":", 1)
            return (user, password)
        return ("", raw)
    return None


def aggregate_paginated(adapter, scope, query_filter, rules, dimensions, *, max_pages=40, page_size=250, budget_seconds=5.0):
    """Read a bounded, stable set of logical pages or explicitly reject an incomplete aggregate."""
    qf = replace(query_filter, direction="newer", include_body=False,
                 accepted_before=query_filter.accepted_before or datetime.now(timezone.utc))
    dims = [d for d in dimensions if d in {"kind", "resource_type", "resource_id", "actor_ref", "stream", "record_type"}]
    seen = set()
    counts = defaultdict(int)
    edge = None
    as_of = datetime.now(timezone.utc).isoformat()
    deadline = time.monotonic() + budget_seconds
    for _ in range(max_pages):
        page = adapter.query(scope, qf, rules=rules, limit=page_size, after_key=edge, as_of=as_of)
        for event in page.events:
            if event.identity_key in seen:
                continue
            seen.add(event.identity_key)
            counts[tuple(getattr(event, d, None) for d in dims)] += 1
        if page.partial:
            raise AdapterError("AGGREGATE_PARTIAL", "external aggregate exceeded the complete-query budget")
        if not page.has_more:
            return tuple(AggregateBucket(dimensions=dict(zip(dims, key)), count=value)
                         for key, value in sorted(counts.items(), key=lambda item: tuple(str(v) for v in item[0])))
        if not page.events or time.monotonic() >= deadline:
            break
        last = page.events[-1]
        next_edge = (str(last.seq) if qf.execution_id else last.occurred_at.isoformat(), last.event_id)
        if next_edge == edge:
            break
        edge = next_edge
    raise AdapterError("AGGREGATE_PARTIAL", "external aggregate exceeded the complete-query budget")


class LogStorageAdapter(Protocol):
    """三类后端（Django DB / ClickHouse / VictoriaLogs）统一实现协议。"""

    driver: str

    def capabilities(self) -> BackendCapabilities:
        ...

    def probe(self) -> ProbeResult:
        ...

    def write_batch(
        self,
        events: Sequence[LogEventV1],
        *,
        epoch: int,
    ) -> BatchResult:
        ...

    def query(
        self,
        scope: LogScope,
        query_filter: LogQueryFilter,
        *,
        rules: Sequence[DeletionRuleSnapshot],
        limit: int,
        after_key: tuple[str, ...] | None = None,
        as_of: str | None = None,
    ) -> AdapterQueryResult:
        ...

    def lookup_migration_events(self, events: Sequence[LogEventV1]) -> list[LogEventV1]:
        """Read exact target identities for one bounded migration verification batch."""
        ...

    def scan_execution(
        self,
        scope: LogScope,
        execution_id: str,
        *,
        rules: Sequence[DeletionRuleSnapshot],
        stream: str | None = None,
        seq_from: int | None = None,
        seq_to: int | None = None,
        limit: int = 1000,
    ) -> AdapterQueryResult:
        ...

    def aggregate(
        self,
        scope: LogScope,
        query_filter: LogQueryFilter,
        *,
        rules: Sequence[DeletionRuleSnapshot],
        dimensions: Sequence[str],
    ) -> tuple[AggregateBucket, ...]:
        ...

    def purge(
        self,
        scope: LogScope,
        selector: LogDeletionSelector,
    ) -> tuple[bool, int]:
        """尝试物理清理。返回 ``(physically_deleted, affected_count)``。"""
        ...


def build_adapter(
    profile: ProfileSnapshot,
    *,
    credential_resolver: CredentialResolver = default_credential_resolver,
    http_client: object | None = None,
) -> LogStorageAdapter:
    """根据路由档案构造对应后端适配器实例。"""
    if profile.driver == "django":
        from src.apps.core.business_logs.adapters.django_db import DjangoDBLogAdapter

        return DjangoDBLogAdapter()
    if profile.driver == "clickhouse":
        from src.apps.core.business_logs.adapters.clickhouse import ClickHouseLogAdapter

        return ClickHouseLogAdapter(
            profile,
            credential_resolver=credential_resolver,
            http_client=http_client,
        )
    if profile.driver == "victorialogs":
        from src.apps.core.business_logs.adapters.victorialogs import VictoriaLogsAdapter

        return VictoriaLogsAdapter(
            profile,
            credential_resolver=credential_resolver,
            http_client=http_client,
        )
    raise AdapterError("UNSUPPORTED_DRIVER", f"unsupported log driver: {profile.driver}")
