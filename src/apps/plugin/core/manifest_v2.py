"""严格、无反射的 API v2 插件数据访问清单编译器。"""

from __future__ import annotations

import re
from dataclasses import dataclass, replace
from collections.abc import Mapping

from src.apps.core.plugin_services.contracts import SystemOperationGrant
from src.apps.plugin.core.data_contracts import (
    ApiV2DataContract,
    AtomicUpdateGrant,
    CacheKeyFieldGrant,
    CacheNamespaceGrant,
    ConcurrencyGrant,
    ModelScopeGrant,
    NamedQueryGrant,
    PluginModelGrant,
    RelationGrant,
    RestrictedCountScope,
)


_IDENTIFIER = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
_NAMESPACE = re.compile(r"^[a-z][a-z0-9_]*$")
_MODEL_OPERATIONS = frozenset({"get", "list", "count", "create", "create_many", "update", "delete", "upsert"})
_CACHE_OPERATIONS = frozenset({"get", "set", "add", "delete"})
_FILTER_OPERATORS = frozenset({"eq", "ne", "in", "lt", "lte", "gt", "gte", "contains", "startswith", "is_null"})
_LEGACY_FIELDS = frozenset({"database_access", "cache_keys"})
_MODEL_FIELD_TYPES = frozenset({
    "auto", "int", "integer", "bigint", "float", "bool", "boolean", "str", "string", "char",
    "text", "datetime", "date", "json", "uuid", "slug", "decimal",
})
_MODEL_FIELD_KEYS = frozenset({
    "type", "null", "blank", "index", "db_index", "max_length", "max_digits", "decimal_places",
    "primary_key", "default", "retain_db_default", "unique", "auto_now_add", "auto_now", "choices", "db_column",
})


def _mapping(value: object, *, field: str) -> Mapping:
    """校验取值为映射对象，否则抛出 ValueError。"""
    if not isinstance(value, Mapping):
        raise ValueError(f"{field} 必须是对象")
    return value


def _list(value: object, *, field: str) -> list:
    """校验取值为列表，否则抛出 ValueError。"""
    if not isinstance(value, list):
        raise ValueError(f"{field} 必须是列表")
    return value


def _unknown_fields(value: Mapping, allowed: frozenset[str], *, field: str) -> None:
    """拒绝映射中出现允许集合之外的未知字段。

    Raises:
        ValueError: 存在未知字段时抛出。
    """
    unknown = set(value) - allowed
    if unknown:
        raise ValueError(f"{field} 包含未知字段: {', '.join(sorted(unknown))}")


def _identifier(value: object, *, field: str) -> str:
    """校验并归一化标识符取值。

    Raises:
        ValueError: 取值不是合法标识符时抛出。
    """
    normalised = str(value or "").strip()
    if not _IDENTIFIER.fullmatch(normalised):
        raise ValueError(f"{field} 必须是标识符")
    return normalised


def _operation(
    value: object,
    *,
    field: str,
    allowed: frozenset[str],
    allow_empty: bool = False,
) -> frozenset[str]:
    """校验操作列表：去空、去重且不得超出允许集合。

    Raises:
        ValueError: 含未声明操作、空操作或重复项时抛出。
    """
    values = _list(value, field=field)
    result = frozenset(str(item or "").strip() for item in values)
    if (not result and not allow_empty) or "" in result or not result <= allowed:
        raise ValueError(f"{field} 包含未声明操作")
    if len(result) != len(values):
        raise ValueError(f"{field} 包含重复操作")
    return result


def _field_names(value: object, *, field: str) -> frozenset[str]:
    """校验数据库字段声明，同时保留由宿主数据库适配器解释的类型细节。"""
    if not isinstance(value, Mapping):
        raise ValueError(f"{field} 必须是字段映射")
    names: list[str] = []
    for name, definition in value.items():
        names.append(_identifier(name, field=field))
        if isinstance(definition, str):
            if definition.strip().lower() not in _MODEL_FIELD_TYPES:
                raise ValueError(f"{field}.{name}.type 不受支持")
            continue
        definition = _mapping(definition, field=f"{field}.{name}")
        _unknown_fields(definition, _MODEL_FIELD_KEYS, field=f"{field}.{name}")
        if "db_column" in definition:
            _identifier(
                definition.get("db_column"),
                field=f"{field}.{name}.db_column",
            )
        field_type = str(definition.get("type") or "").strip().lower()
        if field_type not in _MODEL_FIELD_TYPES:
            raise ValueError(f"{field}.{name}.type 不受支持")
    result = frozenset(names)
    if not result:
        raise ValueError(f"{field} 不能为空")
    return result | {"id"}


_ORDERING_DESC_PREFIX = "-"


def _ordering_item(value: object, *, field: str) -> str:
    """校验单个排序项，接受 Django 风格的 ``-field`` 降序前缀。

    只剥一个前缀且不允许中间出现空白：``"- f"`` 这类写法属拼写错误，静默
    规范化会掩盖清单作者的意图。

    Args:
        value: 声明值。
        field: 报错用的字段路径。

    Returns:
        校验通过的排序项，降序时保留前缀。

    Raises:
        ValueError: 排序项不是合法标识符，或前缀后不是紧邻的标识符。
    """
    text = str(value or "").strip()
    prefix = ""
    if text.startswith(_ORDERING_DESC_PREFIX):
        prefix = _ORDERING_DESC_PREFIX
        text = text[len(_ORDERING_DESC_PREFIX):]
        if not text or text != text.strip():
            raise ValueError(f"{field} 必须是标识符")
    return prefix + _identifier(text, field=field)


def _ordering_list(value: object, *, field: str) -> tuple[str, ...]:
    """校验排序项列表，按归一化字段名判重。

    ``"x"`` 与 ``"-x"`` 指向同一字段，方向不同不构成两条独立授权，因此按剥掉
    前缀后的字段名判重。

    Args:
        value: 声明值。
        field: 报错用的字段路径。

    Returns:
        校验通过的排序项元组。

    Raises:
        ValueError: 含非法项或同一字段重复声明。
    """
    items = tuple(
        _ordering_item(item, field=field)
        for item in _list(value, field=field)
    )
    normalized = [item.lstrip(_ORDERING_DESC_PREFIX) for item in items]
    if len(set(normalized)) != len(normalized):
        raise ValueError(f"{field} 不能重复")
    return items


def _declared_field_list(
    value: object,
    *,
    field: str,
    known: frozenset[str],
    allow_empty: bool = True,
    allow_descending: bool = False,
) -> tuple[str, ...]:
    """校验字段名列表。

    Args:
        value: 声明值。
        field: 报错用的字段路径。
        known: 允许引用的字段集合。
        allow_empty: 是否允许空列表。
        allow_descending: 是否接受 Django 风格的 ``-`` 降序前缀（ordering 专用）。

    Returns:
        校验通过的字段名元组。

    Raises:
        ValueError: 列表含非法标识符、重复项、引用未声明字段或不应为空。
    """
    values = _list(value, field=field)
    if allow_descending:
        names = _ordering_list(values, field=field)
        if not allow_empty and not names:
            raise ValueError(f"{field} 不能为空或不能重复")
    else:
        names = tuple(_identifier(item, field=field) for item in values)
        if len(set(names)) != len(names) or (not allow_empty and not names):
            raise ValueError(f"{field} 不能为空或不能重复")
    if not {name.lstrip(_ORDERING_DESC_PREFIX) for name in names} <= known:
        raise ValueError(f"{field} 引用了未声明字段")
    return names


def _filters(
    value: object,
    *,
    field: str,
    known: frozenset[str] | None,
) -> tuple[tuple[str, frozenset[str]], ...]:
    """校验过滤声明映射，返回按字段名排序的 (字段, 操作符集合) 元组。

    Raises:
        ValueError: 引用未声明字段或操作符非法时抛出。
    """
    mapping = _mapping(value, field=field)
    result: list[tuple[str, frozenset[str]]] = []
    for name, operators in mapping.items():
        normalised_name = _identifier(name, field=field)
        if known is not None and normalised_name not in known:
            raise ValueError(f"{field} 引用了未声明字段")
        result.append((normalised_name, _operation(operators, field=field, allowed=_FILTER_OPERATORS)))
    return tuple(sorted(result, key=lambda item: item[0]))


def _scope(value: object, *, known: frozenset[str]) -> ModelScopeGrant:
    """校验 access.scope 声明并构造冻结的范围授权。

    Raises:
        ValueError: kind 非法或用户/项目字段引用未声明字段时抛出。
    """
    data = _mapping(value, field="access.scope")
    _unknown_fields(data, frozenset({"kind", "user_field", "project_field"}), field="access.scope")
    kind = str(data.get("kind") or "").strip()
    if kind not in {"plugin", "user", "project", "user_project"}:
        raise ValueError("access.scope.kind 无效")
    user_field = str(data.get("user_field") or "")
    project_field = str(data.get("project_field") or "")
    if kind in {"user", "user_project"}:
        user_field = _identifier(user_field, field="access.scope.user_field")
        if user_field not in known:
            raise ValueError("access.scope.user_field 引用了未声明字段")
    elif user_field:
        raise ValueError("plugin/project scope 不得声明 user_field")
    if kind in {"project", "user_project"}:
        project_field = _identifier(project_field, field="access.scope.project_field")
        if project_field not in known:
            raise ValueError("access.scope.project_field 引用了未声明字段")
    elif project_field:
        raise ValueError("plugin/user scope 不得声明 project_field")
    return ModelScopeGrant(kind=kind, user_field=user_field, project_field=project_field)


def _concurrency(value: object, *, known: frozenset[str]) -> ConcurrencyGrant:
    """校验 access.concurrency 声明（版本字段与幂等键字段）。

    Raises:
        ValueError: 引用未声明字段时抛出。
    """
    data = _mapping(value, field="access.concurrency")
    _unknown_fields(data, frozenset({"version_field", "idempotency_field"}), field="access.concurrency")
    version_field = str(data.get("version_field") or "")
    idempotency_field = str(data.get("idempotency_field") or "")
    for field_name, value_name in (("version_field", version_field), ("idempotency_field", idempotency_field)):
        if value_name:
            value_name = _identifier(value_name, field=f"access.concurrency.{field_name}")
            if value_name not in known:
                raise ValueError(f"access.concurrency.{field_name} 引用了未声明字段")
            if field_name == "version_field":
                version_field = value_name
            else:
                idempotency_field = value_name
    return ConcurrencyGrant(version_field=version_field, idempotency_field=idempotency_field)


def _relations(value: object, *, source_fields: frozenset[str]) -> tuple[RelationGrant, ...]:
    """校验模型关系声明列表（方向、基数、本地/远端字段与授权边界）。

    Raises:
        ValueError: 声明重复、字段越界或取值非法时抛出。
    """
    relations: list[RelationGrant] = []
    names: set[str] = set()
    for item in _list(value, field="relations"):
        data = _mapping(item, field="relations[]")
        _unknown_fields(
            data,
            frozenset({"name", "target", "direction", "local_field", "remote_field", "cardinality", "operations", "filters", "ordering", "max_page_size"}),
            field="relations[]",
        )
        name = _identifier(data.get("name"), field="relations.name")
        if name in names:
            raise ValueError("relations.name 重复")
        names.add(name)
        direction = str(data.get("direction") or "")
        cardinality = str(data.get("cardinality") or "")
        if direction not in {"forward", "reverse"} or cardinality not in {"one", "many"}:
            raise ValueError("关系方向或基数无效")
        local_field = _identifier(data.get("local_field"), field="relations.local_field")
        if local_field not in source_fields:
            raise ValueError("relations.local_field 引用了未声明字段")
        max_page_size = int(data.get("max_page_size", 100))
        if not 1 <= max_page_size <= 500:
            raise ValueError("relations.max_page_size 超出范围")
        relations.append(RelationGrant(
            name=name,
            target=_identifier(data.get("target"), field="relations.target"),
            direction=direction,
            local_field=local_field,
            remote_field=_identifier(data.get("remote_field"), field="relations.remote_field"),
            cardinality=cardinality,
            # SDK 当前只提供只读关系查询；未实现的 attach/detach 不得先以
            # 清单形式暴露，避免出现已审批但没有固定 DTO/并发语义的能力。
            operations=_operation(data.get("operations"), field="relations.operations", allowed=frozenset({"read"})),
            # 关系过滤/排序作用于 target；target 的字段集合会在全部模型
            # 编译完成后校验，不能误用 source_fields。
            filters=_filters(data.get("filters", {}), field="relations.filters", known=None),
            ordering=_ordering_list(
                data.get("ordering", []),
                field="relations.ordering",
            ),
            max_page_size=max_page_size,
        ))
    return tuple(relations)


def _restricted_count_scope(value: object) -> RestrictedCountScope:
    """校验受限计数查询的所有权模型声明。

    Raises:
        ValueError: 模型、字段、角色或权限声明非法时抛出。
    """
    data = _mapping(value, field="access.named_queries.restricted_count")
    parts = (
        "reference_model", "reference_owner_field", "reference_scope_field",
        "owner_model", "owner_scope_field", "scope_model", "scope_owner_user_field",
        "membership_model", "membership_scope_field", "membership_user_field",
        "membership_role_field",
    )
    _unknown_fields(data, frozenset((*parts, "membership_roles", "required_permission")), field="restricted_count")
    parsed = {name:_identifier(data.get(name), field="restricted_count." + name) for name in parts}
    roles = _list(data.get("membership_roles"), field="restricted_count.membership_roles")
    if not 1 <= len(roles) <= 8 or any(type(role) is not str or not _NAMESPACE.fullmatch(role) or len(role)>32 for role in roles) or len(set(roles)) != len(roles):
        raise ValueError("restricted_count.membership_roles 无效")
    if len({parsed["reference_model"], parsed["owner_model"], parsed["scope_model"], parsed["membership_model"]}) != 4:
        raise ValueError("restricted_count 所有权模型必须分别声明")
    permission = data.get("required_permission")
    if type(permission) is not str or not re.fullmatch(r"plugin\.[a-zA-Z0-9_-]+\.[a-zA-Z0-9_.-]{1,100}", permission) or ".." in permission:
        raise ValueError("restricted_count.required_permission 必须是精确插件权限")
    return RestrictedCountScope(**parsed, membership_roles=tuple(sorted(roles)), required_permission=permission)


def _named_queries(value: object, *, known: frozenset[str]) -> tuple[NamedQueryGrant, ...]:
    """校验命名查询声明列表（标量聚合或分页两种形态）。

    Raises:
        ValueError: 声明重复、字段越界或形态约束不满足时抛出。
    """
    result: list[NamedQueryGrant] = []
    names: set[str] = set()
    for item in _list(value, field="access.named_queries"):
        data = _mapping(item, field="access.named_queries[]")
        _unknown_fields(
            data,
            frozenset({"name", "result", "filters", "aggregate", "field", "group_fields", "max_groups", "restricted_count"}),
            field="access.named_queries[]",
        )
        name = _identifier(data.get("name"), field="access.named_queries.name")
        if name in names:
            raise ValueError("access.named_queries.name 重复")
        names.add(name)
        result_type = str(data.get("result") or "")
        if result_type not in {"scalar", "page"}:
            raise ValueError("access.named_queries.result 无效")
        aggregate = str(data.get("aggregate") or "").strip()
        value_field = str(data.get("field") or "").strip()
        group_fields = _declared_field_list(
            data.get("group_fields", []), field="access.named_queries.group_fields", known=known,
        )
        max_groups = int(data.get("max_groups", 0))
        if result_type == "scalar":
            if aggregate not in {"count", "min", "max", "sum"}:
                raise ValueError("标量命名查询必须声明受支持 aggregate")
            if aggregate == "count" and not value_field:
                value_field = "id"
            value_field = _identifier(value_field, field="access.named_queries.field")
            if value_field not in known:
                raise ValueError("access.named_queries.field 引用了未声明字段")
            if group_fields:
                if not 1 <= max_groups <= 500:
                    raise ValueError("分组命名查询必须声明 max_groups")
            elif max_groups:
                raise ValueError("未分组命名查询不得声明 max_groups")
        elif aggregate or value_field or group_fields or max_groups:
            raise ValueError("页面命名查询不得声明聚合字段")
        filters = _filters(data.get("filters", {}), field="access.named_queries.filters", known=known)
        restricted = _restricted_count_scope(data["restricted_count"]) if "restricted_count" in data else None
        if restricted is not None and (result_type != "scalar" or aggregate != "count" or value_field != "id" or
                group_fields or max_groups or len(filters) != 1 or filters[0][1] != frozenset({"eq"})):
            raise ValueError("restricted_count 仅允许单一精确字段、未分组 count(id)")
        result.append(NamedQueryGrant(
            name=name, result=result_type, filters=filters,
            aggregate=aggregate, field=value_field, group_fields=group_fields, max_groups=max_groups,
            restricted_count=restricted,
        ))
    return tuple(result)


def _atomic_updates(value: object, *, known: frozenset[str]) -> tuple[AtomicUpdateGrant, ...]:
    """校验原子更新声明列表（增量、减量、置空赋值三种操作）。

    Raises:
        ValueError: 声明重复、目标字段不可写或输入字段与操作不匹配时抛出。
    """
    result: list[AtomicUpdateGrant] = []
    names: set[str] = set()
    for item in _list(value, field="access.atomic_updates"):
        data = _mapping(item, field="access.atomic_updates[]")
        _unknown_fields(
            data, frozenset({"name", "target_field", "operation", "input_fields"}),
            field="access.atomic_updates[]",
        )
        name = _identifier(data.get("name"), field="access.atomic_updates.name")
        if name in names:
            raise ValueError("access.atomic_updates.name 重复")
        names.add(name)
        target_field = _identifier(data.get("target_field"), field="access.atomic_updates.target_field")
        if target_field not in known:
            raise ValueError("access.atomic_updates.target_field 引用了未声明字段")
        operation = str(data.get("operation") or "").strip()
        if operation not in {"increment", "decrement", "set_if_null"}:
            raise ValueError("access.atomic_updates.operation 无效")
        input_fields = tuple(
            _identifier(item, field="access.atomic_updates.input_fields")
            for item in _list(data.get("input_fields"), field="access.atomic_updates.input_fields")
        )
        if not input_fields or len(set(input_fields)) != len(input_fields):
            raise ValueError("access.atomic_updates.input_fields 不能为空或不能重复")
        expected_inputs = ("amount",) if operation in {"increment", "decrement"} else ("value",)
        if input_fields != expected_inputs:
            raise ValueError("access.atomic_updates.input_fields 与操作不匹配")
        result.append(AtomicUpdateGrant(
            name=name, target_field=target_field, operation=operation, input_fields=input_fields,
        ))
    return tuple(result)


def _models(value: object) -> tuple[PluginModelGrant, ...]:
    """编译 database_models 声明：校验字段、访问授权、关系与命名查询引用。

    受限计数的所有权模型绑定物理表指纹，防止同名模型换表后继承旧授权。

    Raises:
        ValueError: 声明非法或跨模型引用越界时抛出。
    """
    models: list[PluginModelGrant] = []
    names: set[str] = set()
    for item in _list(value, field="database_models"):
        data = _mapping(item, field="database_models[]")
        _unknown_fields(
            data,
            frozenset({"name", "table", "fields", "foreign_keys", "indexes", "constraints", "unique_together", "ordering", "access", "relations"}),
            field="database_models[]",
        )
        name = _identifier(data.get("name"), field="database_models.name")
        if name in names:
            raise ValueError("database_models.name 重复")
        names.add(name)
        table = _identifier(data.get("table"), field="database_models.table")
        fields = _field_names(data.get("fields"), field="database_models.fields")
        for schema_field in ("foreign_keys", "indexes", "constraints", "unique_together", "ordering"):
            if schema_field not in data:
                continue
            expected_type = Mapping if schema_field == "foreign_keys" else list
            if not isinstance(data[schema_field], expected_type):
                raise ValueError(f"database_models.{schema_field} 类型无效")
        foreign_keys = data.get("foreign_keys") or {}
        for field_name, foreign_key in foreign_keys.items():
            clean_name = _identifier(field_name, field="database_models.foreign_keys")
            if clean_name in fields:
                raise ValueError("database_models.foreign_keys 不得覆盖普通字段")
            foreign_key = _mapping(foreign_key, field="database_models.foreign_keys[]")
            _unknown_fields(
                foreign_key,
                frozenset({"to", "on_delete", "related_name", "null", "blank", "db_index", "default"}),
                field="database_models.foreign_keys[]",
            )
            target = str(foreign_key.get("to") or "").strip()
            if target != "self" and not _IDENTIFIER.fullmatch(target):
                raise ValueError("API v2 外键只能引用本插件已声明模型")
            fields = fields | {clean_name}
        access = _mapping(data.get("access"), field="database_models.access")
        _unknown_fields(
            access,
            frozenset({"operations", "readable_fields", "writable_fields", "filters", "ordering", "max_page_size", "scope", "concurrency", "named_queries", "atomic_updates"}),
            field="database_models.access",
        )
        max_page_size = int(access.get("max_page_size", 100))
        if not 1 <= max_page_size <= 500:
            raise ValueError("database_models.access.max_page_size 超出范围")
        writable_fields = frozenset(
            _declared_field_list(access.get("writable_fields"), field="database_models.access.writable_fields", known=fields)
        )
        atomic_updates = _atomic_updates(access.get("atomic_updates", []), known=fields)
        for atomic_update in atomic_updates:
            if atomic_update.target_field not in writable_fields:
                raise ValueError("access.atomic_updates.target_field 必须是可写字段")
        operations = _operation(
            access.get("operations"),
            field="database_models.access.operations",
            allowed=_MODEL_OPERATIONS,
            allow_empty=True,
        )
        concurrency = _concurrency(access.get("concurrency", {}), known=fields)
        if "create_many" in operations and "create" not in operations:
            raise ValueError("create_many 模型必须同时声明 create 操作")
        if {"create", "create_many", "upsert"} & operations and not concurrency.idempotency_field:
            raise ValueError("create/upsert 模型必须声明 access.concurrency.idempotency_field")
        models.append(PluginModelGrant(
            name=name,
            table=table,
            declared_fields=fields,
            operations=operations,
            readable_fields=frozenset(_declared_field_list(access.get("readable_fields"), field="database_models.access.readable_fields", known=fields)),
            writable_fields=writable_fields,
            filters=_filters(access.get("filters", {}), field="database_models.access.filters", known=fields),
            ordering=_declared_field_list(
                access.get("ordering", []),
                field="database_models.access.ordering",
                known=fields,
                allow_descending=True,
            ),
            max_page_size=max_page_size,
            scope=_scope(access.get("scope"), known=fields),
            concurrency=concurrency,
            relations=_relations(data.get("relations", []), source_fields=fields),
            named_queries=_named_queries(access.get("named_queries", []), known=fields),
            atomic_updates=atomic_updates,
        ))
    by_name = {model.name: model for model in models}
    resolved: list[PluginModelGrant] = []
    for model in models:
        named_queries: list[NamedQueryGrant] = []
        for query in model.named_queries:
            guard = query.restricted_count
            if guard is None:
                named_queries.append(query)
                continue
            if model.scope.kind != "plugin":
                raise ValueError("restricted_count 使用单独受审的所有权范围，模型 scope 必须为 plugin")
            if query.filters[0][0] in model.readable_fields:
                raise ValueError("restricted_count 过滤字段不得出现在普通可读投影")
            checks = (
                (guard.reference_model, ("id", guard.reference_owner_field, guard.reference_scope_field)),
                (guard.owner_model, ("id", guard.owner_scope_field)),
                (guard.scope_model, ("id", guard.scope_owner_user_field)),
                (guard.membership_model, (guard.membership_scope_field, guard.membership_user_field, guard.membership_role_field)),
            )
            for name, fields in checks:
                target = by_name.get(name)
                if target is None or len(set(fields)) != len(fields) or not set(fields) <= target.declared_fields or name == model.name:
                    raise ValueError("restricted_count 不得引用未声明的同插件所有权模型或字段")
            # 同一逻辑模型名指向不同物理声明时，不得继承旧的已审批命名范围。
            tables = tuple(sorted([(model.name, model.table), *[(name, by_name[name].table) for name,_ in checks]]))
            named_queries.append(replace(query, restricted_count=replace(guard, bound_tables=tables)))
        relations: list[RelationGrant] = []
        for relation in model.relations:
            target = by_name.get(relation.target)
            if target is None:
                raise ValueError("relations.target 必须是本插件已声明模型")
            if relation.remote_field not in target.declared_fields:
                raise ValueError("relations.remote_field 引用了目标模型未声明字段")
            relation_filter_fields = {name for name, _operators in relation.filters}
            if not relation_filter_fields <= target.declared_fields:
                raise ValueError("relations.filters 引用了目标模型未声明字段")
            relation_ordering_fields = {
                item.lstrip(_ORDERING_DESC_PREFIX) for item in relation.ordering
            }
            if not relation_ordering_fields <= target.declared_fields:
                raise ValueError("relations.ordering 引用了目标模型未声明字段")
            target_filters = dict(target.filters)
            for field_name, operators in relation.filters:
                if field_name not in target_filters or not operators <= target_filters[field_name]:
                    raise ValueError("relations.filters 不得超出目标模型过滤授权")
            relation_ordering = {item.lstrip(_ORDERING_DESC_PREFIX) for item in relation.ordering}
            target_ordering = {item.lstrip(_ORDERING_DESC_PREFIX) for item in target.ordering}
            if not relation_ordering <= target_ordering:
                raise ValueError("relations.ordering 不得超出目标模型排序授权")
            relations.append(relation)
        resolved.append(replace(model, relations=tuple(relations), named_queries=tuple(named_queries)))
    return tuple(resolved)


def _system_operations(value: object) -> tuple[SystemOperationGrant, ...]:
    """校验 system_services 声明并构造系统操作授权列表。

    Raises:
        ValueError: 服务名、操作、用途非法或重复时抛出。
    """
    if value in (None, {}):
        return ()
    services = _mapping(value, field="system_services")
    grants: list[SystemOperationGrant] = []
    seen: set[tuple[str, str]] = set()
    for service, operations in services.items():
        service_name = _identifier(service, field="system_services.service")
        for item in _list(operations, field=f"system_services.{service_name}"):
            data = _mapping(item, field="system_services[]")
            _unknown_fields(data, frozenset({"operation", "purpose"}), field="system_services[]")
            operation = str(data.get("operation") or "").strip()
            if not operation or "*" in operation or operation.startswith(".") or operation.endswith("."):
                raise ValueError("system_services.operation 无效")
            purpose = data.get("purpose")
            if isinstance(purpose, Mapping):
                purpose = " ".join(str(item or "").strip() for item in purpose.values()).strip()
            purpose = str(purpose or "").strip()
            if not purpose:
                raise ValueError("system_services.purpose 不能为空")
            key = (service_name, operation)
            if key in seen:
                raise ValueError("system_services 操作重复")
            seen.add(key)
            grants.append(SystemOperationGrant(service_name, operation, purpose))
    return tuple(grants)


def _cache_key_fields(value: object) -> tuple[CacheKeyFieldGrant, ...]:
    """校验缓存命名空间的键字段声明（str/int/uuid/enum 四种类型）。

    Raises:
        ValueError: 字段重复、类型约束不满足或列表为空时抛出。
    """
    fields: list[CacheKeyFieldGrant] = []
    names: set[str] = set()
    for item in _list(value, field="cache_namespaces.key_fields"):
        data = _mapping(item, field="cache_namespaces.key_fields[]")
        _unknown_fields(data, frozenset({"name", "type", "max_length", "enum_values"}), field="cache_namespaces.key_fields[]")
        name = _identifier(data.get("name"), field="cache_namespaces.key_fields.name")
        if name in names:
            raise ValueError("cache_namespaces.key_fields.name 重复")
        names.add(name)
        value_type = str(data.get("type") or "")
        if value_type not in {"str", "int", "uuid", "enum"}:
            raise ValueError("cache_namespaces.key_fields.type 无效")
        max_length = data.get("max_length")
        enum_values = tuple(str(item) for item in data.get("enum_values", ()))
        if value_type == "str":
            max_length = int(max_length or 0)
            if max_length < 1:
                raise ValueError("str 缓存键必须声明正 max_length")
        elif max_length is not None:
            raise ValueError("仅 str 缓存键允许 max_length")
        if value_type == "enum":
            if not enum_values or len(set(enum_values)) != len(enum_values):
                raise ValueError("enum 缓存键必须声明不重复 enum_values")
        elif enum_values:
            raise ValueError("仅 enum 缓存键允许 enum_values")
        fields.append(CacheKeyFieldGrant(name=name, value_type=value_type, max_length=max_length, enum_values=enum_values))
    if not fields:
        raise ValueError("cache_namespaces.key_fields 不能为空")
    return tuple(fields)


def _cache_namespaces(value: object) -> tuple[CacheNamespaceGrant, ...]:
    """校验缓存命名空间声明（TTL、值大小、丢失容忍与恢复策略）。

    Raises:
        ValueError: 命名、TTL、大小或敏感标记非法时抛出。
    """
    if value in (None, []):
        return ()
    result: list[CacheNamespaceGrant] = []
    names: set[str] = set()
    for item in _list(value, field="cache_namespaces"):
        data = _mapping(item, field="cache_namespaces[]")
        _unknown_fields(
            data,
            frozenset({"name", "operations", "key_fields", "default_ttl_seconds", "max_ttl_seconds", "max_value_bytes", "loss_tolerance", "recovery", "sensitive"}),
            field="cache_namespaces[]",
        )
        name = str(data.get("name") or "").strip()
        if not _NAMESPACE.fullmatch(name) or name in names:
            raise ValueError("cache_namespaces.name 无效或重复")
        names.add(name)
        default_ttl = int(data.get("default_ttl_seconds", 0))
        max_ttl = int(data.get("max_ttl_seconds", 0))
        max_value_bytes = int(data.get("max_value_bytes", 0))
        if default_ttl < 1 or max_ttl < default_ttl:
            raise ValueError("cache_namespaces TTL 无效")
        if not 1 <= max_value_bytes <= 1024 * 1024:
            raise ValueError("cache_namespaces.max_value_bytes 超出范围")
        loss_tolerance = str(data.get("loss_tolerance") or "")
        recovery = str(data.get("recovery") or "").strip()
        if loss_tolerance not in {"acceptable", "recoverable"} or not recovery:
            raise ValueError("cache_namespaces 必须声明 loss_tolerance 和 recovery")
        sensitive = data.get("sensitive")
        if not isinstance(sensitive, bool):
            raise ValueError("cache_namespaces.sensitive 必须是布尔值")
        result.append(CacheNamespaceGrant(
            name=name,
            operations=_operation(data.get("operations"), field="cache_namespaces.operations", allowed=_CACHE_OPERATIONS),
            key_fields=_cache_key_fields(data.get("key_fields")),
            default_ttl_seconds=default_ttl,
            max_ttl_seconds=max_ttl,
            max_value_bytes=max_value_bytes,
            loss_tolerance=loss_tolerance,
            recovery=recovery,
            sensitive=sensitive,
        ))
    return tuple(result)


_GUARD_SECTION_FIELDS = frozenset({
    "kinds", "scopes", "reviewer_sources", "assessors",
    "approval_backend", "event_subscriptions",
})
_GUARD_KIND_FIELDS = frozenset({
    "id", "label", "payload_schema", "base_risk", "scope_kind",
    "grant_match_fields", "revisable", "undoable", "ui_component",
    "interactive", "async", "assessors",
})
_GUARD_SCOPE_FIELDS = frozenset({"kind", "reviewers", "viewers"})
_GUARD_REVIEWER_SOURCE_FIELDS = frozenset({"id", "label", "resolve"})
_GUARD_ASSESSOR_FIELDS = frozenset({"id", "applies_to", "resolve"})
_GUARD_BACKEND_FIELDS = frozenset({"id", "resolve"})
_GUARD_RISKS = frozenset({"none", "low", "medium", "high", "critical"})
_GUARD_RESOLVER = re.compile(r"^[A-Za-z_][A-Za-z0-9_.]*:[A-Za-z_][A-Za-z0-9_]*$")


@dataclass(frozen=True)
class PluginGuardKindDeclaration:
    """插件声明的受控操作类型；id 为短名。"""

    id: str
    label: Mapping[str, str]
    payload_schema: str
    base_risk: str
    scope_kind: str
    grant_match_fields: tuple[str, ...] = ()
    revisable: bool = False
    undoable: bool = False
    ui_component: str = ""
    interactive: bool = True
    async_capable: bool = True
    assessors: tuple[str, ...] = ()


@dataclass(frozen=True)
class PluginGuardScopeDeclaration:
    """插件声明的资源范围与审批人/可见者解析函数。"""

    kind: str
    reviewers: str = ""
    viewers: str = ""


@dataclass(frozen=True)
class PluginGuardReviewerSourceDeclaration:
    """插件声明的动态审批人来源。"""

    id: str
    label: Mapping[str, str]
    resolve: str = ""


@dataclass(frozen=True)
class PluginGuardAssessorDeclaration:
    """插件声明的风险评估器。"""

    id: str
    applies_to: str
    resolve: str = ""


@dataclass(frozen=True)
class PluginGuardBackendDeclaration:
    """插件声明的团队审批后端。"""

    id: str
    resolve: str


@dataclass(frozen=True)
class PluginGuardContract:
    """插件 ``guard`` 段的完整声明。"""

    kinds: tuple[PluginGuardKindDeclaration, ...] = ()
    scopes: tuple[PluginGuardScopeDeclaration, ...] = ()
    reviewer_sources: tuple[PluginGuardReviewerSourceDeclaration, ...] = ()
    assessors: tuple[PluginGuardAssessorDeclaration, ...] = ()
    approval_backend: PluginGuardBackendDeclaration | None = None
    event_subscriptions: tuple[str, ...] = ()


def _guard_label(value: object, *, field: str) -> Mapping[str, str]:
    """校验本地化标签映射。"""
    data = _mapping(value, field=field)
    if not data:
        raise ValueError(f"{field} 不能为空")
    result: dict[str, str] = {}
    for key, text in data.items():
        language = str(key or "").strip()
        localized = str(text or "").strip()
        if not language or not localized:
            raise ValueError(f"{field} 的键和值都不能为空")
        result[language] = localized[:200]
    return result


def _guard_relative_path(value: object, *, field: str, prefix: str) -> str:
    """校验插件目录内相对路径。"""
    text = str(value or "").strip()
    if (
        not text
        or text.startswith("/")
        or ".." in text.split("/")
        or text.startswith("plugin:")
        or "\\" in text
    ):
        raise ValueError(f"{field} 必须是插件内相对路径")
    if prefix and not text.startswith(prefix):
        raise ValueError(f"{field} 必须位于 {prefix} 下")
    return text


def _guard_scope_kind(value: object, *, field: str, plugin_id: str) -> str:
    """把范围 kind 归一化为本插件命名空间或 system。"""
    text = str(value or "").strip()
    if text == "system":
        return text
    if text.startswith("plugin:"):
        prefix = f"plugin:{plugin_id}/" if plugin_id else ""
        if not prefix or not text.startswith(prefix):
            raise ValueError(f"{field} 不能引用其他插件的范围")
        scope_name = text[len(prefix):]
        if not _IDENTIFIER.fullmatch(scope_name):
            raise ValueError(f"{field} 非法")
        return text
    if not _IDENTIFIER.fullmatch(text):
        raise ValueError(f"{field} 非法")
    if not plugin_id:
        return text
    return f"plugin:{plugin_id}/{text}"


def _guard_resolver(value: object, *, field: str) -> str:
    """校验 ``module:function`` 形式的后端引用。"""
    text = str(value or "").strip()
    if not _GUARD_RESOLVER.fullmatch(text):
        raise ValueError(f"{field} 必须是 module:function 形式")
    return text


def normalize_api_v2_guard_contract(
    manifest: Mapping[str, object],
    *,
    plugin_id: str = "",
) -> PluginGuardContract:
    """校验插件 ``guard`` 声明并返回冻结契约。

    插件只允许声明自己的短名；宿主补全为 ``plugin:<plugin_id>/<kind>``。
    payload schema 与 UI 组件必须使用插件目录内相对路径，禁止绝对路径、
    ``..`` 和其他插件命名空间。
    """
    manifest = _mapping(manifest, field="manifest")
    section = manifest.get("guard")
    if section is None:
        return PluginGuardContract()
    section = _mapping(section, field="guard")
    _unknown_fields(section, _GUARD_SECTION_FIELDS, field="guard")

    kinds: list[PluginGuardKindDeclaration] = []
    seen_kinds: set[str] = set()
    for index, item in enumerate(_list(section.get("kinds", []), field="guard.kinds")):
        field = f"guard.kinds[{index}]"
        data = _mapping(item, field=field)
        _unknown_fields(data, _GUARD_KIND_FIELDS, field=field)
        kind_id = _identifier(data.get("id"), field=f"{field}.id")
        if kind_id in seen_kinds:
            raise ValueError(f"{field}.id 重复")
        seen_kinds.add(kind_id)
        risk = str(data.get("base_risk") or "").strip().lower()
        if risk not in _GUARD_RISKS:
            raise ValueError(f"{field}.base_risk 非法")
        grant_fields = _list(data.get("grant_match_fields", []), field=f"{field}.grant_match_fields")
        normalized_grant_fields: list[str] = []
        for grant_index, grant_field in enumerate(grant_fields):
            name = str(grant_field or "").strip()
            if not _IDENTIFIER.fullmatch(name) or name in normalized_grant_fields:
                raise ValueError(f"{field}.grant_match_fields[{grant_index}] 非法或重复")
            normalized_grant_fields.append(name)
        assessors = _list(data.get("assessors", []), field=f"{field}.assessors")
        normalized_assessors: list[str] = []
        for assessor_index, assessor in enumerate(assessors):
            name = str(assessor or "").strip()
            if not _IDENTIFIER.fullmatch(name) or name in normalized_assessors:
                raise ValueError(f"{field}.assessors[{assessor_index}] 非法或重复")
            normalized_assessors.append(name)
        for flag in ("revisable", "undoable", "interactive", "async"):
            if flag in data and not isinstance(data[flag], bool):
                raise ValueError(f"{field}.{flag} 必须是布尔值")
        kinds.append(PluginGuardKindDeclaration(
            id=kind_id,
            label=_guard_label(data.get("label", {"zh-CN": kind_id, "en": kind_id}), field=f"{field}.label"),
            payload_schema=_guard_relative_path(data.get("payload_schema"), field=f"{field}.payload_schema", prefix=""),
            base_risk=risk,
            scope_kind=_guard_scope_kind(data.get("scope_kind", "system"), field=f"{field}.scope_kind", plugin_id=plugin_id),
            grant_match_fields=tuple(normalized_grant_fields),
            revisable=bool(data.get("revisable", False)),
            undoable=bool(data.get("undoable", False)),
            ui_component=_guard_relative_path(
                data.get("ui_component"), field=f"{field}.ui_component", prefix="frontend/",
            ) if data.get("ui_component") else "",
            interactive=bool(data.get("interactive", True)),
            async_capable=bool(data.get("async", True)),
            assessors=tuple(normalized_assessors),
        ))
    if any(not kind.interactive and not kind.async_capable for kind in kinds):
        raise ValueError("guard.kinds 至少需要一种执行模式")

    scopes: list[PluginGuardScopeDeclaration] = []
    seen_scopes: set[str] = set()
    for index, item in enumerate(_list(section.get("scopes", []), field="guard.scopes")):
        field = f"guard.scopes[{index}]"
        data = _mapping(item, field=field)
        _unknown_fields(data, _GUARD_SCOPE_FIELDS, field=field)
        scope_kind = str(data.get("kind") or "").strip()
        if not _IDENTIFIER.fullmatch(scope_kind) or scope_kind in seen_scopes:
            raise ValueError(f"{field}.kind 非法或重复")
        seen_scopes.add(scope_kind)
        scopes.append(PluginGuardScopeDeclaration(
            kind=scope_kind,
            reviewers=_guard_resolver(data["reviewers"], field=f"{field}.reviewers") if data.get("reviewers") else "",
            viewers=_guard_resolver(data["viewers"], field=f"{field}.viewers") if data.get("viewers") else "",
        ))

    reviewer_sources: list[PluginGuardReviewerSourceDeclaration] = []
    for index, item in enumerate(_list(section.get("reviewer_sources", []), field="guard.reviewer_sources")):
        field = f"guard.reviewer_sources[{index}]"
        data = _mapping(item, field=field)
        _unknown_fields(data, _GUARD_REVIEWER_SOURCE_FIELDS, field=field)
        source_id = _identifier(data.get("id"), field=f"{field}.id")
        reviewer_sources.append(PluginGuardReviewerSourceDeclaration(
            id=source_id,
            label=_guard_label(data.get("label", {"zh-CN": source_id, "en": source_id}), field=f"{field}.label"),
            resolve=_guard_resolver(data["resolve"], field=f"{field}.resolve") if data.get("resolve") else "",
        ))

    assessors: list[PluginGuardAssessorDeclaration] = []
    for index, item in enumerate(_list(section.get("assessors", []), field="guard.assessors")):
        field = f"guard.assessors[{index}]"
        data = _mapping(item, field=field)
        _unknown_fields(data, _GUARD_ASSESSOR_FIELDS, field=field)
        assessor_id = _identifier(data.get("id"), field=f"{field}.id")
        applies_to = str(data.get("applies_to") or "own").strip()
        if applies_to not in {"own", "global"}:
            raise ValueError(f"{field}.applies_to 只能是 own 或 global")
        assessors.append(PluginGuardAssessorDeclaration(
            id=assessor_id,
            applies_to=applies_to,
            resolve=_guard_resolver(data["resolve"], field=f"{field}.resolve") if data.get("resolve") else "",
        ))

    approval_backend: PluginGuardBackendDeclaration | None = None
    backend_section = section.get("approval_backend")
    if backend_section is not None:
        data = _mapping(backend_section, field="guard.approval_backend")
        _unknown_fields(data, _GUARD_BACKEND_FIELDS, field="guard.approval_backend")
        approval_backend = PluginGuardBackendDeclaration(
            id=_identifier(data.get("id"), field="guard.approval_backend.id"),
            resolve=_guard_resolver(data.get("resolve"), field="guard.approval_backend.resolve"),
        )

    subscriptions: list[str] = []
    for index, item in enumerate(_list(section.get("event_subscriptions", []), field="guard.event_subscriptions")):
        name = str(item or "").strip()
        if not name.startswith("guard.") or len(name) > 128:
            raise ValueError(f"guard.event_subscriptions[{index}] 只能订阅 guard.* 事件")
        subscriptions.append(name)

    return PluginGuardContract(
        kinds=tuple(kinds),
        scopes=tuple(scopes),
        reviewer_sources=tuple(reviewer_sources),
        assessors=tuple(assessors),
        approval_backend=approval_backend,
        event_subscriptions=tuple(subscriptions),
    )


def normalize_api_v2_data_contract(manifest: Mapping[str, object]) -> ApiV2DataContract:
    """只编译 API v2 显式声明；任何旧接口或未知结构均失败关闭。"""
    manifest = _mapping(manifest, field="manifest")
    if manifest.get("api_version") != 2:
        raise ValueError("该数据契约仅支持 api_version: 2")
    for field in sorted(_LEGACY_FIELDS & set(manifest)):
        raise ValueError(f"api_version: 2 禁止声明 {field}")
    return ApiV2DataContract(
        system_operations=_system_operations(manifest.get("system_services")),
        plugin_models=_models(manifest.get("database_models", [])),
        cache_namespaces=_cache_namespaces(manifest.get("cache_namespaces")),
    )
