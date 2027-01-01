"""通用时序数据查询端口（TelemetryPort）。

让插件按 manifest 声明的 allowlist 查询 TDengine 超级表，并通过受控流写入
自身的高频数值指标。

设计要点（AGENTS.md）：

- 所有跨层 DTO 是冻结 ``dataclass``；不可变以确保跨插件安全。
- 写入仅允许本插件已声明的 ``telemetry_write`` 流；宿主自动绑定 plugin_id。
- 过滤值必须经过参数化转义（``_quote_filter_value``）以防 SQL 注入。
- 三种 scope：``own_plugin`` / ``all_nodes`` / ``project_scoped``；
  ``project_scoped`` 强制要求 filters 中携带 ``project_id`` 等于 actor 的项目。
- TelemetryAccessDenied 是显式异常类，便于上层捕获并审计。

注：TDengine REST API 不支持原生 SQL 占位符；"参数化" 的实现是值经过
``_quote_filter_value`` 严格白名单 + 单引号转义后再注入 SQL。等价于
prepared statement 的安全保证，并且适合 REST 协议。
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Protocol

from src.apps.plugin.ports.command import ActorContext


class TelemetryAccessDenied(PermissionError):
    """插件查询的超级表 / scope 未在 manifest 中声明，或越权访问其他项目数据。"""


VALID_FILTER_OPS: frozenset[str] = frozenset({"eq", "in", "ge", "le", "between"})
VALID_SCOPES: frozenset[str] = frozenset({"own_plugin", "all_nodes", "project_scoped"})
VALID_AGGREGATIONS: frozenset[str] = frozenset({
    "avg", "max", "min", "sum", "count", "last", "first", "none",
})


@dataclass(frozen=True)
class TelemetryFilter:
    """单个过滤条件。

    ``op`` 必须为 ``VALID_FILTER_OPS`` 之一；构造时类型检查不通过会直接抛错。
    """
    field: str
    op: Literal["eq", "in", "ge", "le", "between"]
    value: object  # str / int / float / list / tuple

    def __post_init__(self):
        """校验过滤条件的字段、操作符与取值类型。"""
        if not isinstance(self.field, str) or not self.field.strip():
            raise ValueError("TelemetryFilter.field 不能为空")
        if not isinstance(self.op, str) or self.op not in VALID_FILTER_OPS:
            raise ValueError(
                f"TelemetryFilter.op 必须是 {sorted(VALID_FILTER_OPS)} 之一，收到 {self.op!r}"
            )
        if self.op in ("in", "between"):
            if not isinstance(self.value, (list, tuple)):
                raise ValueError(
                    f"TelemetryFilter.op={self.op} 时 value 必须是 list 或 tuple"
                )
            if self.op == "between" and len(tuple(self.value)) != 2:
                raise ValueError("TelemetryFilter.op=between 时 value 必须正好包含 2 个元素")
            if self.op == "in" and not self.value:
                raise ValueError("TelemetryFilter.op=in 时 value 不能为空")
        else:
            if not isinstance(self.value, (str, int, float, bool)):
                raise ValueError(
                    f"TelemetryFilter.op={self.op} 时 value 必须是标量"
                )


@dataclass(frozen=True)
class TelemetryTimeRange:
    """时间范围（unix 秒）。"""
    start_ts: int
    end_ts: int

    def __post_init__(self):
        """校验时间范围为非负整数且 start_ts 不大于 end_ts。"""
        if not isinstance(self.start_ts, int) or isinstance(self.start_ts, bool):
            raise ValueError("TelemetryTimeRange.start_ts 必须是 int")
        if not isinstance(self.end_ts, int) or isinstance(self.end_ts, bool):
            raise ValueError("TelemetryTimeRange.end_ts 必须是 int")
        if self.start_ts < 0 or self.end_ts < 0:
            raise ValueError("TelemetryTimeRange 时间戳必须非负")
        if self.start_ts > self.end_ts:
            raise ValueError("TelemetryTimeRange.start_ts 必须 <= end_ts")


@dataclass(frozen=True)
class TelemetryAggregation:
    """聚合配置；bucket_seconds 为时间窗口大小（None 表示不分桶）。"""
    function: Literal["avg", "max", "min", "sum", "count", "last", "first", "none"]
    bucket_seconds: int | None = None

    def __post_init__(self):
        """校验聚合函数与分桶窗口大小。"""
        if not isinstance(self.function, str) or self.function not in VALID_AGGREGATIONS:
            raise ValueError(
                f"TelemetryAggregation.function 必须是 {sorted(VALID_AGGREGATIONS)} 之一"
            )
        if self.bucket_seconds is not None:
            if not isinstance(self.bucket_seconds, int) or isinstance(self.bucket_seconds, bool):
                raise ValueError("TelemetryAggregation.bucket_seconds 必须是 int 或 None")
            if self.bucket_seconds < 1:
                raise ValueError("TelemetryAggregation.bucket_seconds 必须 >= 1")


@dataclass(frozen=True)
class TelemetryRow:
    """单行查询结果（不可变快照）。

    ``tags`` / ``values`` 是元组的元组，跨插件返回时保证调用方无法就地改写。
    """
    ts: int
    tags: tuple[tuple[str, object], ...]
    values: tuple[tuple[str, object], ...]
    from_fallback: bool = False

    def __post_init__(self):
        """校验查询结果快照各字段的类型。"""
        if type(self.from_fallback) is not bool:
            raise ValueError("TelemetryRow.from_fallback 必须是 bool")
        if not isinstance(self.ts, int) or isinstance(self.ts, bool):
            raise ValueError("TelemetryRow.ts 必须是 int")
        if not isinstance(self.tags, tuple):
            raise ValueError("TelemetryRow.tags 必须是 tuple")
        if not isinstance(self.values, tuple):
            raise ValueError("TelemetryRow.values 必须是 tuple")


@dataclass(frozen=True)
class TelemetryAccessSpec:
    """插件清单中 ``telemetry_access[*]`` 的规范化形态。"""
    super_table: str
    scope: Literal["own_plugin", "all_nodes", "project_scoped"]

    def __post_init__(self):
        """校验超级表名与访问 scope 的合法性。"""
        if not isinstance(self.super_table, str) or not self.super_table.strip():
            raise ValueError("TelemetryAccessSpec.super_table 不能为空")
        if not isinstance(self.scope, str) or self.scope not in VALID_SCOPES:
            raise ValueError(
                f"TelemetryAccessSpec.scope 必须是 {sorted(VALID_SCOPES)} 之一"
            )


@dataclass(frozen=True)
class TelemetryWriteSpec:
    """插件清单中 ``telemetry_write[*]`` 的规范化流声明。"""

    stream: str

    def __post_init__(self) -> None:
        """校验写入流名称非空。"""
        if not isinstance(self.stream, str) or not self.stream.strip():
            raise ValueError('TelemetryWriteSpec.stream 不能为空')


@dataclass(frozen=True)
class TelemetryMetricSample:
    """通用插件数值指标样本，实体归属由 ``entity_id`` 显式携带。"""

    entity_id: str
    metric_name: str
    sequence: int
    numeric_value: float
    source: str
    partition: int
    timestamp_ms: int | None = None

    def __post_init__(self) -> None:
        """校验指标样本各字段的类型与取值范围。"""
        if not isinstance(self.entity_id, str) or not self.entity_id.strip():
            raise ValueError('TelemetryMetricSample.entity_id 不能为空')
        if not isinstance(self.metric_name, str) or not self.metric_name.strip():
            raise ValueError('TelemetryMetricSample.metric_name 不能为空')
        if isinstance(self.sequence, bool) or not isinstance(self.sequence, int) or self.sequence < 0:
            raise ValueError('TelemetryMetricSample.sequence 必须是非负整数')
        if isinstance(self.numeric_value, bool) or not isinstance(self.numeric_value, (int, float)):
            raise ValueError('TelemetryMetricSample.numeric_value 必须是数值')
        if not isinstance(self.source, str) or not self.source.strip():
            raise ValueError('TelemetryMetricSample.source 不能为空')
        if isinstance(self.partition, bool) or not isinstance(self.partition, int) or self.partition < 0:
            raise ValueError('TelemetryMetricSample.partition 必须是非负整数')
        if self.timestamp_ms is not None and (
            isinstance(self.timestamp_ms, bool)
            or not isinstance(self.timestamp_ms, int)
            or self.timestamp_ms <= 0
        ):
            raise ValueError('TelemetryMetricSample.timestamp_ms 必须是正整数或 None')


class TelemetryPort(Protocol):
    """主系统暴露给插件的通用时序数据查询端口。"""

    def query(
        self,
        plugin_id: str,
        actor_context: ActorContext | None,
        super_table: str,
        filters: tuple[TelemetryFilter, ...],
        time_range: TelemetryTimeRange,
        aggregation: TelemetryAggregation | None = None,
    ) -> tuple[TelemetryRow, ...]:
        """查询 TDengine 超级表。

        - 必须按 manifest ``telemetry_access`` 校验 ``super_table`` 是否在 allowlist。
        - 必须按 scope 做 IDOR：
          - ``own_plugin``: 自动注入 ``plugin_id`` filter（如表带该 tag）。
          - ``all_nodes``: 不做额外约束。
          - ``project_scoped``: filters 必须包含 ``project_id`` 且匹配 actor 项目权限；
            无最终用户的后台调用（``actor_context is None``）直接拒绝。
        - 过滤值必须通过 ``_quote_filter_value`` 转义；禁止字符串拼接原始值。
        - 返回不可变 ``TelemetryRow`` 元组。
        """
        ...

    def write_metrics(
        self,
        plugin_id: str,
        project_id: str,
        stream: str,
        samples: tuple[TelemetryMetricSample, ...],
    ) -> int:
        """写入调用插件声明的高频数值指标流。"""
        ...

    def write_history_metrics(
        self, plugin_id: str, project_id: str, stream: str,
        samples: tuple[TelemetryMetricSample, ...],
    ) -> int:
        """短时同步写入可选历史并返回已确认写入数量。"""
        ...

    def enqueue_metrics(
        self, plugin_id: str, project_id: str, stream: str,
        samples: tuple[TelemetryMetricSample, ...],
    ) -> int:
        """提交尽力而为的历史指标，返回入队数量。"""
        ...


__all__ = [
    "TelemetryPort",
    "TelemetryFilter",
    "TelemetryTimeRange",
    "TelemetryAggregation",
    "TelemetryRow",
    "TelemetryAccessSpec",
    "TelemetryWriteSpec",
    "TelemetryMetricSample",
    "TelemetryAccessDenied",
    "VALID_FILTER_OPS",
    "VALID_SCOPES",
    "VALID_AGGREGATIONS",
]
