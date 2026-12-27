"""插件数据与缓存声明（API v2）的冻结编译结果。"""

from __future__ import annotations

from dataclasses import asdict, dataclass
import hashlib
import json

from src.apps.core.plugin_services.contracts import SystemOperationGrant


@dataclass(frozen=True)
class ModelScopeGrant:
    """模型数据访问的范围授权（插件、用户、项目或用户+项目）。"""

    kind: str
    user_field: str = ""
    project_field: str = ""


@dataclass(frozen=True)
class ConcurrencyGrant:
    """模型并发控制授权（乐观版本字段与幂等键字段）。"""

    version_field: str = ""
    idempotency_field: str = ""


@dataclass(frozen=True)
class RelationGrant:
    """模型间关系访问授权（方向、基数、字段与过滤/排序边界）。"""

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
class RestrictedCountScope:
    """受限计数的内部所有权证明；其中的字段绝不投影给调用方。"""
    reference_model: str
    reference_owner_field: str
    reference_scope_field: str
    owner_model: str
    owner_scope_field: str
    scope_model: str
    scope_owner_user_field: str
    membership_model: str
    membership_scope_field: str
    membership_user_field: str
    membership_role_field: str
    membership_roles: tuple[str, ...]
    required_permission: str
    bound_tables: tuple[tuple[str, str], ...] = ()


@dataclass(frozen=True)
class NamedQueryGrant:
    """命名查询授权（标量聚合或分页两种结果形态）。"""

    name: str
    result: str
    filters: tuple[tuple[str, frozenset[str]], ...] = ()
    aggregate: str = ""
    field: str = ""
    group_fields: tuple[str, ...] = ()
    max_groups: int = 0
    restricted_count: RestrictedCountScope | None = None

    def restricted_approval_id(self, model: str) -> str:
        """生成受限计数查询的审批标识，绑定完整范围声明内容。

        Raises:
            ValueError: 查询未声明受限计数范围时抛出。
        """
        if self.restricted_count is None:
            raise ValueError("not an independently approved restricted count")
        # 审批绑定到精确的范围声明本身，而不是可变的查询名；
        # 所有权、角色或过滤条件变化必须重新走审批。
        body = json.dumps({"name": self.name, "filters": [(k, sorted(v)) for k,v in self.filters],
                           "scope": asdict(self.restricted_count), "aggregate": self.aggregate,
                           "field": self.field}, separators=(",",":"), sort_keys=True).encode()
        return f"data:{model}:restricted_count:{self.name}:{hashlib.sha256(body).hexdigest()}"


@dataclass(frozen=True)
class AtomicUpdateGrant:
    """原子更新授权（增量、减量或置空赋值）。"""

    name: str
    target_field: str
    operation: str
    input_fields: tuple[str, ...]


@dataclass(frozen=True)
class PluginModelGrant:
    """单个插件模型的完整数据访问授权（字段、操作、过滤与关系）。"""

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
        """返回该模型全部需要审批的权限标识（普通操作 + 受限计数）。"""
        ordinary = [f"data:{self.name}:{operation}" for operation in self.operations]
        restricted = [query.restricted_approval_id(self.name) for query in self.named_queries if query.restricted_count is not None]
        return tuple(sorted(ordinary + restricted))


@dataclass(frozen=True)
class CacheKeyFieldGrant:
    """缓存键字段授权（类型、长度与枚举取值约束）。"""

    name: str
    value_type: str
    max_length: int | None = None
    enum_values: tuple[str, ...] = ()


@dataclass(frozen=True)
class CacheNamespaceGrant:
    """缓存命名空间授权（操作、TTL、值大小与丢失恢复策略）。"""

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
        """返回该缓存命名空间全部需要审批的权限标识。"""
        return tuple(sorted(f"cache:{self.name}:{operation}" for operation in self.operations))


@dataclass(frozen=True)
class ApiV2DataContract:
    """插件数据契约（API v2）的完整编译结果（系统操作、模型与缓存命名空间）。"""

    system_operations: tuple[SystemOperationGrant, ...] = ()
    plugin_models: tuple[PluginModelGrant, ...] = ()
    cache_namespaces: tuple[CacheNamespaceGrant, ...] = ()
