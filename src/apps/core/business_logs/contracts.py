"""通用业务日志存储契约与不可变 DTO（对应 LogEventV1 与服务接口）。"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
import re
from typing import Any, Literal, Mapping
from uuid import UUID

RecordType = Literal["event", "fragment", "gap", "end"]
Coverage = Literal["complete", "pending_only", "partial"]
DriverName = Literal["django", "clickhouse", "victorialogs"]
BatchItemStatus = Literal["accepted", "duplicate", "staged", "queued", "conflict", "failed", "deleted"]
DeletionSelectorType = Literal["time", "resource", "resource_time", "event"]
QueryDirection = Literal["tail", "older", "newer"]

FORBIDDEN_ATTR_KEYS: frozenset[str] = frozenset({
    "schema_version",
    "event_id",
    "owner",
    "scope_id",
    "kind",
    "occurred_at",
    "accepted_at",
    "resource_type",
    "resource_id",
    "actor_ref",
    "execution_id",
    "stream",
    "seq",
    "source_offset",
    "stored_offset",
    "record_type",
    "body",
    "byte_len",
    "digest",
    "part_no",
    "seq_key",
    "_time",
    "_msg",
    "_stream",
})

ALLOWED_RECORD_TYPES: frozenset[str] = frozenset({"event", "fragment", "gap", "end"})
ALLOWED_DRIVERS: frozenset[str] = frozenset({"django", "clickhouse", "victorialogs"})
ALLOWED_DELETION_SELECTORS: frozenset[str] = frozenset({"time", "resource", "resource_time", "event"})
ALLOWED_DIRECTIONS: frozenset[str] = frozenset({"tail", "older", "newer"})
MAX_EVENT_BODY_BYTES = 1024 * 1024
MAX_ATTR_JSON_BYTES = 64 * 1024
MAX_INT64 = (1 << 63) - 1
_SEQ_KEY_WIDTH = 20
_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def ensure_utc(dt: datetime, *, field_name: str = "timestamp") -> datetime:
    """要求时间值带时区并归一化为 UTC。"""
    if not isinstance(dt, datetime):
        raise ValueError(f"{field_name} must be a datetime")
    if dt.tzinfo is None or dt.utcoffset() is None:
        raise ValueError(f"{field_name} must be timezone-aware (UTC)")
    return dt.astimezone(timezone.utc)


def compute_body_digest(body: bytes) -> str:
    """计算受保护正文字节的 SHA-256 十六进制摘要。"""
    return sha256(body).hexdigest()


def format_seq_key(seq: int | None) -> str | None:
    """将非负整数序号编码为 20 位 ASCII 十进制字符串（VictoriaLogs 派生字段）。"""
    if seq is None:
        return None
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0 or seq > MAX_INT64:
        raise ValueError("seq must be an integer in [0, 2^63-1]")
    return str(seq).zfill(_SEQ_KEY_WIDTH)


def format_seq_upper_bound(end_exclusive: int) -> str:
    """为左闭右开范围计算任意精度上界对应的 20 位字符串（不经浮点）。"""
    if isinstance(end_exclusive, bool) or not isinstance(end_exclusive, int) or end_exclusive < 0:
        raise ValueError("end_exclusive must be a non-negative integer")
    if end_exclusive > MAX_INT64 + 1:
        raise ValueError("end_exclusive exceeds BIGINT+1 boundary")
    return str(end_exclusive).zfill(_SEQ_KEY_WIDTH)


def parse_uuid_str(value: str | UUID, *, field_name: str = "id") -> str:
    """规范化 UUID 字符串。"""
    if isinstance(value, UUID):
        return str(value)
    if not isinstance(value, str) or not value.strip():
        raise ValueError(f"{field_name} must be a valid UUID string")
    return str(UUID(value.strip()))


def validate_attrs(attrs: Mapping[str, Any] | None, *, allowed_keys: frozenset[str] | None = None) -> dict[str, Any]:
    """校验扩展字段：禁止覆盖身份/授权字段，限制允许键集合与大小。"""
    if attrs is None:
        return {}
    if not isinstance(attrs, Mapping):
        raise ValueError("attrs must be a mapping")
    cleaned: dict[str, Any] = {}
    for raw_key, value in attrs.items():
        if not isinstance(raw_key, str) or not raw_key:
            raise ValueError("attrs keys must be non-empty strings")
        if raw_key in FORBIDDEN_ATTR_KEYS:
            raise ValueError(f"attrs key '{raw_key}' collides with reserved identity field")
        if allowed_keys is not None and raw_key not in allowed_keys:
            raise ValueError(f"attrs key '{raw_key}' is not declared for this log kind")
        cleaned[raw_key] = value
    import json
    encoded = json.dumps(cleaned, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    if len(encoded.encode("utf-8")) > MAX_ATTR_JSON_BYTES:
        raise ValueError("attrs exceeds maximum allowed size")
    return cleaned


@dataclass(frozen=True)
class LogScope:
    """由宿主可信上下文构造的查询/写入授权范围。"""

    owner: str
    scope_id: str
    kinds: tuple[str, ...] = ()
    actor_ref: str = ""
    auth_version: int = 0
    allowed_resource_ids: tuple[str, ...] | None = None
    allowed_execution_ids: tuple[str, ...] | None = None
    is_system: bool = False

    def permits(self, event: LogEventV1) -> bool:
        return (
            self.owner == event.owner and self.scope_id == event.scope_id
            and (not self.kinds or event.kind in self.kinds)
            and (self.allowed_resource_ids is None or event.resource_id in self.allowed_resource_ids)
            and (self.allowed_execution_ids is None or event.execution_id in self.allowed_execution_ids)
        )

    def __post_init__(self) -> None:
        if not self.owner or not isinstance(self.owner, str):
            raise ValueError("LogScope.owner is required")
        if not self.scope_id or not isinstance(self.scope_id, str):
            raise ValueError("LogScope.scope_id is required")


@dataclass(frozen=True)
class LogEventV1:
    """统一业务日志事件契约（schema_version = 1）。"""

    event_id: str
    owner: str
    scope_id: str
    kind: str
    occurred_at: datetime
    accepted_at: datetime
    resource_type: str
    resource_id: str
    body: bytes = b""
    schema_version: int = 1
    actor_ref: str | None = None
    execution_id: str | None = None
    stream: str | None = None
    seq: int | None = None
    source_offset: int | None = None
    stored_offset: int | None = None
    record_type: RecordType = "event"
    attrs: dict[str, Any] = field(default_factory=dict)
    digest: str = ""

    def __post_init__(self) -> None:
        if self.schema_version != 1:
            raise ValueError(f"unsupported schema_version: {self.schema_version}")
        normalized_event_id = parse_uuid_str(self.event_id, field_name="event_id")
        object.__setattr__(self, "event_id", normalized_event_id)
        if not self.owner or not self.scope_id or not self.kind:
            raise ValueError("owner, scope_id, and kind are required")
        if not self.resource_type or not self.resource_id:
            raise ValueError("resource_type and resource_id are required")
        object.__setattr__(self, "occurred_at", ensure_utc(self.occurred_at, field_name="occurred_at"))
        object.__setattr__(self, "accepted_at", ensure_utc(self.accepted_at, field_name="accepted_at"))
        if self.record_type not in ALLOWED_RECORD_TYPES:
            raise ValueError(f"unsupported record_type: {self.record_type}")
        if not isinstance(self.body, (bytes, bytearray, memoryview)):
            raise ValueError("body must be bytes")
        body_bytes = bytes(self.body)
        if len(body_bytes) > MAX_EVENT_BODY_BYTES:
            raise ValueError("body exceeds MAX_EVENT_BODY_BYTES")
        object.__setattr__(self, "body", body_bytes)
        expected_digest = compute_body_digest(body_bytes)
        if self.digest:
            if not _HEX64_RE.match(self.digest) or self.digest != expected_digest:
                raise ValueError("digest does not match body SHA-256")
        else:
            object.__setattr__(self, "digest", expected_digest)
        if self.seq is not None:
            if isinstance(self.seq, bool) or not isinstance(self.seq, int) or self.seq < 0 or self.seq > MAX_INT64:
                raise ValueError("seq must be in [0, 2^63-1]")
        for offset_field in ("source_offset", "stored_offset"):
            val = getattr(self, offset_field)
            if val is not None and (isinstance(val, bool) or not isinstance(val, int) or val < 0 or val > MAX_INT64):
                raise ValueError(f"{offset_field} must be in [0, 2^63-1]")
        object.__setattr__(self, "attrs", validate_attrs(self.attrs))

    @property
    def byte_len(self) -> int:
        return len(self.body)

    @property
    def identity_key(self) -> tuple[str, str, str]:
        return (self.owner, self.scope_id, self.event_id)

    def sort_key_audit(self) -> tuple[datetime, str, str, str]:
        return (self.occurred_at, self.owner, self.scope_id, self.event_id)

    def sort_key_output(self) -> tuple[int, int, str]:
        return (
            self.seq if self.seq is not None else -1,
            self.stored_offset if self.stored_offset is not None else 0,
            self.event_id,
        )

    def in_window(self, scope: LogScope, query: LogQueryFilter, after: tuple[str, ...] | None, as_of: str | None) -> bool:
        if not scope.permits(self) or (query.kinds and self.kind not in query.kinds):
            return False
        if query.event_id and self.event_id != query.event_id:
            return False
        if query.execution_id and self.execution_id != query.execution_id:
            return False
        if as_of and self.occurred_at > datetime.fromisoformat(as_of):
            return False
        if not after:
            return True
        value = self.seq if query.execution_id else self.occurred_at
        if value is None:
            return False
        edge = (int(after[0]) if query.execution_id else datetime.fromisoformat(after[0]), after[1])
        return (value, self.event_id) > edge if query.direction == "newer" else (value, self.event_id) < edge

    def to_envelope_dict(self) -> dict[str, Any]:
        """序列化为可安全存储/入队的字典（正文使用 base64 保证任意字节可逆）。"""
        import base64

        return {
            "schema_version": self.schema_version,
            "event_id": self.event_id,
            "owner": self.owner,
            "scope_id": self.scope_id,
            "kind": self.kind,
            "occurred_at": self.occurred_at.isoformat(),
            "accepted_at": self.accepted_at.isoformat(),
            "resource_type": self.resource_type,
            "resource_id": self.resource_id,
            "actor_ref": self.actor_ref,
            "execution_id": self.execution_id,
            "stream": self.stream,
            "seq": None if self.seq is None else str(self.seq),
            "source_offset": None if self.source_offset is None else str(self.source_offset),
            "stored_offset": None if self.stored_offset is None else str(self.stored_offset),
            "record_type": self.record_type,
            "body_b64": base64.b64encode(self.body).decode("ascii"),
            "byte_len": self.byte_len,
            "digest": self.digest,
            "attrs": self.attrs,
        }

    @classmethod
    def from_envelope_dict(cls, data: Mapping[str, Any]) -> LogEventV1:
        """从序列化信封恢复事件并严格校验未知字段与摘要。"""
        import base64

        allowed = {
            "schema_version",
            "event_id",
            "owner",
            "scope_id",
            "kind",
            "occurred_at",
            "accepted_at",
            "resource_type",
            "resource_id",
            "actor_ref",
            "execution_id",
            "stream",
            "seq",
            "source_offset",
            "stored_offset",
            "record_type",
            "body_b64",
            "byte_len",
            "digest",
            "attrs",
        }
        unknown = set(data.keys()) - allowed
        if unknown:
            raise ValueError(f"unknown envelope fields: {sorted(unknown)}")
        body = base64.b64decode(str(data.get("body_b64", "")), validate=True)
        if "byte_len" in data and int(data["byte_len"]) != len(body):
            raise ValueError("byte_len does not match decoded body length")

        def _parse_dt(val: Any, name: str) -> datetime:
            if isinstance(val, datetime):
                return ensure_utc(val, field_name=name)
            return ensure_utc(datetime.fromisoformat(str(val).replace("Z", "+00:00")), field_name=name)

        def _parse_opt_int(val: Any) -> int | None:
            if val is None or val == "":
                return None
            return int(val)

        return cls(
            schema_version=int(data.get("schema_version", 1)),
            event_id=str(data["event_id"]),
            owner=str(data["owner"]),
            scope_id=str(data["scope_id"]),
            kind=str(data["kind"]),
            occurred_at=_parse_dt(data["occurred_at"], "occurred_at"),
            accepted_at=_parse_dt(data["accepted_at"], "accepted_at"),
            resource_type=str(data["resource_type"]),
            resource_id=str(data["resource_id"]),
            actor_ref=data.get("actor_ref"),
            execution_id=data.get("execution_id"),
            stream=data.get("stream"),
            seq=_parse_opt_int(data.get("seq")),
            source_offset=_parse_opt_int(data.get("source_offset")),
            stored_offset=_parse_opt_int(data.get("stored_offset")),
            record_type=str(data.get("record_type", "event")),  # type: ignore[arg-type]
            body=body,
            digest=str(data.get("digest", "")),
            attrs=dict(data.get("attrs") or {}),
        )


@dataclass(frozen=True)
class BatchItemResult:
    """单个事件写入结果。"""

    event_id: str
    status: BatchItemStatus
    error_code: str = ""
    retryable: bool = False


@dataclass(frozen=True)
class BatchResult:
    """批次写入结果（accepted/staged 才能推进节点累计确认）。"""

    items: tuple[BatchItemResult, ...]
    backend_epoch: int = 0
    driver: str = ""

    @property
    def accepted_count(self) -> int:
        return sum(1 for item in self.items if item.status in {"accepted", "duplicate", "staged"})

    @property
    def all_durable_or_staged(self) -> bool:
        return all(item.status in {"accepted", "duplicate", "staged", "deleted"} for item in self.items)

    @property
    def failed_items(self) -> tuple[BatchItemResult, ...]:
        return tuple(item for item in self.items if item.status in {"failed", "conflict"})


@dataclass(frozen=True)
class LogQueryFilter:
    """结构化只读查询条件；禁止原生 SQL 或 LogsQL。"""

    kinds: tuple[str, ...] = ()
    event_id: str | None = None
    resource_type: str | None = None
    resource_id: str | None = None
    execution_id: str | None = None
    stream: str | None = None
    time_from: datetime | None = None
    time_to: datetime | None = None
    seq_from: int | None = None
    seq_to: int | None = None
    actor_ref: str | None = None
    attr_filters: dict[str, Any] = field(default_factory=dict)
    contains_field: str | None = None
    contains_text: str | None = None
    direction: QueryDirection = "older"
    include_body: bool = True
    accepted_before: datetime | None = None

    def __post_init__(self) -> None:
        if self.direction not in ALLOWED_DIRECTIONS:
            raise ValueError(f"invalid direction: {self.direction}")
        if self.time_from is not None:
            object.__setattr__(self, "time_from", ensure_utc(self.time_from, field_name="time_from"))
        if self.time_to is not None:
            object.__setattr__(self, "time_to", ensure_utc(self.time_to, field_name="time_to"))
        if self.accepted_before is not None:
            object.__setattr__(self, "accepted_before", ensure_utc(self.accepted_before, field_name="accepted_before"))
        if self.time_from and self.time_to and self.time_from >= self.time_to:
            raise ValueError("time_from must be strictly earlier than time_to")
        if self.seq_from is not None and self.seq_to is not None and self.seq_from >= self.seq_to:
            raise ValueError("seq_from must be strictly less than seq_to")


@dataclass(frozen=True)
class LogPage:
    """统一分页响应。"""

    items: tuple[LogEventV1, ...]
    next_cursor: str | None
    coverage: Coverage
    backend_epoch: int
    as_of: datetime
    has_more: bool = False
    history_status: str = "unknown"


@dataclass(frozen=True)
class LogContext:
    """围绕某条日志定位的前后上下文。"""

    items: tuple[LogEventV1, ...]
    older_cursor: str | None = None
    newer_cursor: str | None = None
    coverage: Coverage = "complete"
    backend_epoch: int = 0


@dataclass(frozen=True)
class LogDeletionSelector:
    """类型化逻辑/物理删除选择器（必须与 ddl.md CHECK 约束严格一致）。"""

    selector_type: DeletionSelectorType
    kind: str
    resource_ref: str | None = None
    event_id: str | None = None
    cutoff_at: datetime | None = None

    def __post_init__(self) -> None:
        if self.selector_type not in ALLOWED_DELETION_SELECTORS:
            raise ValueError(f"invalid selector_type: {self.selector_type}")
        if not self.kind:
            raise ValueError("kind is required")
        if self.cutoff_at is not None:
            object.__setattr__(self, "cutoff_at", ensure_utc(self.cutoff_at, field_name="cutoff_at"))
        if self.event_id is not None:
            object.__setattr__(self, "event_id", parse_uuid_str(self.event_id, field_name="event_id"))
        if self.selector_type == "time":
            if self.cutoff_at is None or self.resource_ref is not None or self.event_id is not None:
                raise ValueError("time selector requires only cutoff_at")
        elif self.selector_type == "resource":
            if not self.resource_ref or self.cutoff_at is not None or self.event_id is not None:
                raise ValueError("resource selector requires only resource_ref")
        elif self.selector_type == "resource_time":
            if not self.resource_ref or self.cutoff_at is None or self.event_id is not None:
                raise ValueError("resource_time selector requires both resource_ref and cutoff_at")
        elif self.selector_type == "event":
            if self.event_id is None or self.cutoff_at is not None or self.resource_ref is not None:
                raise ValueError("event selector requires only event_id")


@dataclass(frozen=True)
class BackendCapabilities:
    """适配器声明的能力集合。"""

    driver: DriverName
    query: bool = True
    append: bool = True
    purge: bool = False
    supports_seq_range: bool = True
    retention_days: int | None = None
    max_record_bytes: int = MAX_EVENT_BODY_BYTES


@dataclass(frozen=True)
class ProbeResult:
    """后端连通性与权限探测结果。"""

    read: bool
    write: bool
    purge: bool
    retention_days: int | None = None
    error_code: str = ""
    latency_ms: int = 0


@dataclass(frozen=True)
class HealthStatus:
    """日志存储健康与积压状态快照。"""

    epoch: int
    read_state: Literal["up", "down", "degraded"]
    write_state: Literal["up", "down", "recovering", "degraded"]
    pending_count: int
    pending_bytes: int
    oldest_pending_at: datetime | None = None
    last_error_code: str | None = None
    confirmed_through: datetime | None = None
    quarantined_count: int = 0


@dataclass(frozen=True)
class AggregateBucket:
    """聚合统计桶。"""

    dimensions: dict[str, Any]
    count: int


@dataclass(frozen=True)
class SearchHit:
    """训练输出按完整逻辑行的字面量关键词命中项。"""

    execution_id: str
    stream: str
    seq_start: str
    seq_end: str
    line_start: str
    match_start: str
    match_end: str
    text: str
    refresh_index: int = 0
    display_ranges: tuple[tuple[int, int], ...] = ()
    segment_start: str = ""
    continued: bool = False


@dataclass(frozen=True)
class SearchPage:
    """训练输出搜索分页结果。"""

    hits: tuple[SearchHit, ...]
    next_cursor: str | None
    coverage: Coverage
    scanned_bytes: int
    total_bytes: int | None
    matched_count: int
    state: Literal["completed", "partial", "queued", "running", "cancelled", "failed"] = "completed"
    error_code: str = ""
    budget_exhausted: bool = False
