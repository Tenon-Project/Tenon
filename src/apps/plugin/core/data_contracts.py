"""API v2 插件数据与缓存声明的冻结编译结果。"""

from __future__ import annotations

from dataclasses import dataclass

from src.apps.core.plugin_services.contracts import SystemOperationGrant


@dataclass(frozen=True)
class ModelScopeGrant:
    kind: str
    user_field: str = ""
    project_field: str = ""


@dataclass(frozen=True)
class ConcurrencyGrant:
    version_field: str = ""
    idempotency_field: str = ""


@dataclass(frozen=True)
class RelationGrant:
    name: str
    target: str
    direction: str
    local_field: str
    remote_field: str
    cardinality: str
    operations: frozenset[str]
    filters: tuple[tuple[str, frozenset[str]], ...] = ()
    ordering: tuple[str, ...] = ()
    max_page_size: int = 100


@dataclass(frozen=True)
class NamedQueryGrant:
    name: str
    result: str
    filters: tuple[tuple[str, frozenset[str]], ...] = ()
    aggregate: str = ""
    field: str = ""
    group_fields: tuple[str, ...] = ()
    max_groups: int = 0


@dataclass(frozen=True)
class AtomicUpdateGrant:
    name: str
    target_field: str
    operation: str
    input_fields: tuple[str, ...]


@dataclass(frozen=True)
class PluginModelGrant:
    name: str
    table: str
    declared_fields: frozenset[str]
    operations: frozenset[str]
    readable_fields: frozenset[str]
    writable_fields: frozenset[str]
    filters: tuple[tuple[str, frozenset[str]], ...]
    ordering: tuple[str, ...]
    max_page_size: int
    scope: ModelScopeGrant
    concurrency: ConcurrencyGrant
    relations: tuple[RelationGrant, ...] = ()
    named_queries: tuple[NamedQueryGrant, ...] = ()
    atomic_updates: tuple[AtomicUpdateGrant, ...] = ()

    @property
    def approval_ids(self) -> tuple[str, ...]:
        return tuple(sorted(f"data:{self.name}:{operation}" for operation in self.operations))


@dataclass(frozen=True)
class CacheKeyFieldGrant:
    name: str
    value_type: str
    max_length: int | None = None
    enum_values: tuple[str, ...] = ()


@dataclass(frozen=True)
class CacheNamespaceGrant:
    name: str
    operations: frozenset[str]
    key_fields: tuple[CacheKeyFieldGrant, ...]
    default_ttl_seconds: int
    max_ttl_seconds: int
    max_value_bytes: int
    loss_tolerance: str
    recovery: str
    sensitive: bool

    @property
    def approval_ids(self) -> tuple[str, ...]:
        return tuple(sorted(f"cache:{self.name}:{operation}" for operation in self.operations))


@dataclass(frozen=True)
class ApiV2DataContract:
    system_operations: tuple[SystemOperationGrant, ...] = ()
    plugin_models: tuple[PluginModelGrant, ...] = ()
    cache_namespaces: tuple[CacheNamespaceGrant, ...] = ()
