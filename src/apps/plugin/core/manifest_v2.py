"""API v2 插件数据访问清单的严格、无反射编译器。"""

from __future__ import annotations

import re
from dataclasses import replace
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
)


_IDENTIFIER = re.compile(r"^[A-Za-z][A-Za-z0-9_]*$")
_NAMESPACE = re.compile(r"^[a-z][a-z0-9_]*$")
_MODEL_OPERATIONS = frozenset({"get", "list", "count", "create", "update", "delete", "upsert"})
_CACHE_OPERATIONS = frozenset({"get", "set", "add", "delete"})
_FILTER_OPERATORS = frozenset({"eq", "ne", "in", "lt", "lte", "gt", "gte", "contains", "startswith", "is_null"})
_LEGACY_FIELDS = frozenset({"database_access", "cache_keys"})
_MODEL_FIELD_TYPES = frozenset({
    "auto", "int", "integer", "bigint", "float", "bool", "boolean", "str", "string", "char",
    "text", "datetime", "date", "json", "uuid", "slug", "decimal",
})
_MODEL_FIELD_KEYS = frozenset({
    "type", "null", "blank", "index", "db_index", "max_length", "max_digits", "decimal_places",
    "primary_key", "default", "unique", "auto_now_add", "auto_now", "choices", "db_column",
})


def _mapping(value: object, *, field: str) -> Mapping:
    if not isinstance(value, Mapping):
        raise ValueError(f"{field} 必须是对象")
    return value


def _list(value: object, *, field: str) -> list:
    if not isinstance(value, list):
        raise ValueError(f"{field} 必须是列表")
    return value


def _unknown_fields(value: Mapping, allowed: frozenset[str], *, field: str) -> None:
    unknown = set(value) - allowed
    if unknown:
        raise ValueError(f"{field} 包含未知字段: {', '.join(sorted(unknown))}")


def _identifier(value: object, *, field: str) -> str:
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
    mapping = _mapping(value, field=field)
    result: list[tuple[str, frozenset[str]]] = []
    for name, operators in mapping.items():
        normalised_name = _identifier(name, field=field)
        if known is not None and normalised_name not in known:
            raise ValueError(f"{field} 引用了未声明字段")
        result.append((normalised_name, _operation(operators, field=field, allowed=_FILTER_OPERATORS)))
    return tuple(sorted(result, key=lambda item: item[0]))


def _scope(value: object, *, known: frozenset[str]) -> ModelScopeGrant:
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


def _named_queries(value: object, *, known: frozenset[str]) -> tuple[NamedQueryGrant, ...]:
    result: list[NamedQueryGrant] = []
    names: set[str] = set()
    for item in _list(value, field="access.named_queries"):
        data = _mapping(item, field="access.named_queries[]")
        _unknown_fields(
            data,
            frozenset({"name", "result", "filters", "aggregate", "field", "group_fields", "max_groups"}),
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
        result.append(NamedQueryGrant(
            name=name, result=result_type,
            filters=_filters(data.get("filters", {}), field="access.named_queries.filters", known=known),
            aggregate=aggregate, field=value_field, group_fields=group_fields, max_groups=max_groups,
        ))
    return tuple(result)


def _atomic_updates(value: object, *, known: frozenset[str]) -> tuple[AtomicUpdateGrant, ...]:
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
        if {"create", "upsert"} & operations and not concurrency.idempotency_field:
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
        resolved.append(replace(model, relations=tuple(relations)))
    return tuple(resolved)


def _system_operations(value: object) -> tuple[SystemOperationGrant, ...]:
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
