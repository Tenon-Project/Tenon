"""面向 API v2 的插件声明式数据仓储。

该模块是 Django ORM 的唯一使用方。插件侧只会得到 SDK 的冻结 DTO，且所有
repository、字段、过滤器、排序、关系与作用域均来自已审批的清单编译结果。
"""

from __future__ import annotations

import json
import hashlib
import logging
from collections import defaultdict
from dataclasses import dataclass
from datetime import date, datetime, time
from decimal import Decimal
from typing import Any, Iterable
from uuid import UUID

from django.core.exceptions import FieldDoesNotExist, ValidationError as DjangoValidationError
from django.db import IntegrityError, InterfaceError, OperationalError, transaction
from django.db.models import (
    Case, Count, DateField, F, ForeignKey, JSONField, Max, Min, Model, Q, Sum,
    UniqueConstraint, UUIDField, Value, When,
)
from django.db.models.fields.related import RelatedField

from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
from src.apps.plugin.core.data_contracts import NamedQueryGrant, PluginModelGrant, RelationGrant
from src.apps.plugin.core.database import PluginModelRegistry
from src.apps.plugin.core.database_errors import plugin_data_error
from src.plugin_sdk.data import (
    AtomicUpdate,
    CreateRecord,
    DataFilter,
    DataPredicate,
    DataQuery,
    NamedQueryRequest,
    PageDTO,
    RecordDTO,
    RecordKey,
    RelationPath,
    RelationFilter,
    ScalarResultDTO,
    UpdateRecord,
    _RecordOperation,
)
from src.plugin_sdk.errors import (
    PluginConflictError,
    PluginNotFoundError,
    PluginPermissionError,
    PluginQuotaError,
    PluginUnavailableError,
    PluginValidationError,
)


_LOG = logging.getLogger(__name__)
_MAX_PREDICATE_DEPTH = 4
_MAX_PREDICATE_LEAVES = 50
_MAX_FILTER_IN_VALUES = 200
_MAX_EXPANDED_RELATION_ROWS = 500
_TEXT_FIELD_TYPES = frozenset({"CharField", "TextField", "SlugField"})
_ORDERING_PREFIX = "-"


@dataclass
class _ExpansionBudget:
    """关联展开的行数预算计数器。"""

    remaining: int = _MAX_EXPANDED_RELATION_ROWS

    def consume(self, amount: int) -> None:
        """消耗指定行数预算，超出上限时抛出配额错误。"""
        if amount < 0 or amount > self.remaining:
            raise PluginQuotaError("关联展开记录数超过 500 条上限")
        self.remaining -= amount


def _safe_value(value: Any) -> Any:
    """将 ORM 字段值转换为 SDK 可安全携带的普通值。"""
    if isinstance(value, UUID):
        return str(value)
    if isinstance(value, (datetime, date, time)):
        return value.isoformat()
    if isinstance(value, Decimal):
        return str(value)
    if isinstance(value, (str, int, float, bool)) or value is None:
        return value
    if isinstance(value, tuple):
        return tuple(_safe_value(item) for item in value)
    if isinstance(value, list):
        return [_safe_value(item) for item in value]
    if isinstance(value, dict):
        return {str(key): _safe_value(item) for key, item in value.items()}
    return str(value)


def _key_value(value: Any) -> str | int:
    """把主键值归一为 str 或 int；布尔值被拒绝作为主键。

    Args:
        value: 原始主键值。

    Returns:
        整数值原样返回，其余转为字符串。

    Raises:
        PluginValidationError: 值为布尔类型时抛出。
    """
    if isinstance(value, bool):
        raise PluginValidationError("布尔值不能作为记录主键")
    if isinstance(value, int):
        return value
    return str(value)


class PluginDataRepository:
    """单个可信调用身份下的固定操作数据网关。"""

    def __init__(
        self,
        *,
        plugin_id: str,
        identity: PluginInvocationIdentity,
        grants: Iterable[PluginModelGrant],
    ):
        """绑定插件标识、调用身份与已授权的数据仓储集合。

        Args:
            plugin_id: 插件标识。
            identity: 可信调用身份。
            grants: 已授权的数据仓储集合。
        """
        self._plugin_id = str(plugin_id)
        self._identity = identity
        self._grants = {grant.name: grant for grant in grants}

    @property
    def plugin_id(self) -> str:
        """返回当前绑定的插件标识。"""
        return self._plugin_id

    @property
    def identity(self) -> PluginInvocationIdentity:
        """返回当前可信调用身份。"""
        return self._identity

    def dispatch(self, repository: str, operation: str, request: object) -> object:
        """把仓储操作分派到对应的处理方法，并统一收敛数据库错误。

        Args:
            repository: 数据仓储名称。
            operation: 操作名称。
            request: 操作请求对象。

        Returns:
            对应操作的返回对象。

        Raises:
            PluginPermissionError: 操作未在清单声明时抛出。
            PluginValidationError: 命名查询标识无效时抛出。
        """
        if operation == "has_restricted_named_query":
            if type(request) is not str or not request or "__" in request or not request.replace("_","a").isalnum():
                raise PluginValidationError("命名查询标识无效")
            # 这是授权元数据，绝不是对记录的查询或枚举。
            grant = self._grants.get(str(repository))
            if grant is None:
                return False
            return any(item.name == request and item.restricted_count is not None
                       for item in grant.named_queries)
        grant = self._grant(repository)
        operations = {
            "get": self._get,
            "get_for_update": self._get_for_update,
            "list": self._list,
            "path_page": self._path_page,
            "create_many": self._create_many,
            "count": self._count,
            "related": self._related,
            "create": self._create,
            "update": self._update,
            "delete": self._delete,
            "delete_many": self._delete_many,
            "upsert": self._upsert,
            "query_named": self._query_named,
            "query_grouped": self._query_grouped,
            "atomic_update": self._atomic_update,
        }
        handler = operations.get(operation)
        if handler is None:
            raise PluginPermissionError("未声明的数据仓储操作")
        try:
            return handler(grant, request)
        except (InterfaceError, OperationalError) as exc:
            raise plugin_data_error(exc) from exc

    def _grant(self, repository: str) -> PluginModelGrant:
        """按名称返回已授权的数据仓储，未授权时抛出权限错误。"""
        grant = self._grants.get(str(repository))
        if grant is None:
            raise PluginPermissionError("插件未获授权访问该数据仓储")
        return grant

    def _model(self, grant: PluginModelGrant):
        """返回仓储对应的已注册 ORM 模型，未注册时抛出不可用错误。"""
        model = PluginModelRegistry.get(self._plugin_id, grant.name)
        if model is None:
            raise PluginUnavailableError("插件数据模型尚未在启用路径注册")
        return model

    @staticmethod
    def _require_operation(grant: PluginModelGrant, operation: str) -> None:
        """断言仓储已声明指定操作，未声明时抛出权限错误。"""
        if operation not in grant.operations:
            raise PluginPermissionError("插件未获授权执行该数据操作")

    @staticmethod
    def _field(model, field_name: str):
        """按名称返回模型的 Django 字段，不存在时抛出校验错误。"""
        try:
            return model._meta.get_field(field_name)
        except FieldDoesNotExist as exc:
            raise PluginValidationError("清单字段与已注册模型不一致") from exc

    def _field_value(self, model, row, field_name: str) -> Any:
        """读取模型行上指定字段的原始值（id 字段直接取主键）。"""
        if field_name == "id":
            return row.pk
        return self._field(model, field_name).value_from_object(row)

    def _visible_queryset(self, grant: PluginModelGrant):
        """返回按数据作用域（用户/项目）过滤后的可见查询集。"""
        model = self._model(grant)
        queryset = model._default_manager.all()
        scope = grant.scope
        if scope.kind in {"user", "user_project"}:
            if self._identity.final_user_id is None:
                raise PluginPermissionError("数据作用域需要最终用户身份")
            queryset = queryset.filter(**{scope.user_field: self._identity.final_user_id})
        if scope.kind in {"project", "user_project"}:
            if not self._identity.project_ids:
                return queryset.none()
            queryset = queryset.filter(**{f"{scope.project_field}__in": self._identity.project_ids})
        return queryset

    def _scope_create_values(self, grant: PluginModelGrant, values: dict[str, Any]) -> dict[str, Any]:
        """为创建写入注入并校验作用域字段，防止伪造用户或未授权项目。"""
        scoped = dict(values)
        scope = grant.scope
        if scope.kind in {"user", "user_project"}:
            if self._identity.final_user_id is None:
                raise PluginPermissionError("数据作用域需要最终用户身份")
            supplied = scoped.get(scope.user_field)
            if supplied is not None and int(supplied) != self._identity.final_user_id:
                raise PluginPermissionError("不得伪造数据所属用户")
            scoped[scope.user_field] = self._identity.final_user_id
        if scope.kind in {"project", "user_project"}:
            project_value = scoped.get(scope.project_field)
            if project_value is None:
                raise PluginValidationError("创建项目作用域记录必须提供项目字段")
            if str(project_value) not in set(self._identity.project_ids):
                raise PluginPermissionError("不得写入未授权项目")
        return scoped

    def _validate_mutable_values(
        self,
        grant: PluginModelGrant,
        values: dict[str, Any],
        *,
        allow_scope_fields: bool,
    ) -> dict[str, Any]:
        """校验可写字段集合并逐字段清理，返回干净的写入字典。

        Raises:
            PluginValidationError: 字段为空、类型或取值无效时抛出。
            PluginPermissionError: 含未声明字段或受保护字段时抛出。
        """
        if not values:
            raise PluginValidationError("写入字段不能为空")
        unknown = set(values) - grant.writable_fields
        if unknown or "id" in values:
            raise PluginPermissionError("写入包含未声明字段")
        scope_fields = {grant.scope.user_field, grant.scope.project_field} - {""}
        if not allow_scope_fields and scope_fields & set(values):
            raise PluginPermissionError("不得变更记录作用域字段")
        protected = {grant.concurrency.version_field, grant.concurrency.idempotency_field} - {""}
        if protected & set(values):
            raise PluginPermissionError("不得直接变更并发控制字段")
        model = self._model(grant)
        cleaned: dict[str, Any] = {}
        for field_name, value in values.items():
            field = self._field(model, field_name)
            if isinstance(value, Model):
                raise PluginValidationError("数据字段不得接收 ORM 模型实例")
            if value is None and field.null:
                cleaned[field_name] = None
                continue
            try:
                if isinstance(field, JSONField) and value in ({}, []):
                    json.dumps(value, cls=field.encoder)
                    cleaned[field_name] = field.to_python(value)
                    field.run_validators(cleaned[field_name])
                else:
                    cleaned[field_name] = field.clean(value, None)
            except (DjangoValidationError, TypeError, ValueError) as exc:
                raise PluginValidationError("数据字段类型或取值无效") from exc
        return cleaned

    def _check_filter_field(self, grant: PluginModelGrant, filter_item: DataFilter, allowed: dict[str, frozenset[str]]) -> Q:
        """校验单个过滤条件的字段与操作符合法性并构造 Q 对象。

        Raises:
            PluginPermissionError: 字段或操作未在清单声明时抛出。
            PluginValidationError: 过滤值类型或取值无效时抛出。
            PluginQuotaError: in 过滤值数量超限时抛出。
        """
        field_name = filter_item.field
        if "__" in field_name or field_name not in grant.readable_fields:
            raise PluginPermissionError("不得使用未授权字段过滤")
        declared = allowed.get(field_name)
        if declared is None or filter_item.operator not in declared:
            raise PluginPermissionError("过滤操作未在清单中声明")
        model = self._model(grant)
        field = self._field(model, field_name)
        internal_type = field.get_internal_type()
        operator = filter_item.operator
        value = filter_item.value
        if operator in {"contains", "startswith"}:
            if internal_type not in _TEXT_FIELD_TYPES or not isinstance(value, str):
                raise PluginValidationError("字符串过滤仅可用于已声明文本字段")
        if operator in {"lt", "lte", "gt", "gte"} and internal_type in _TEXT_FIELD_TYPES:
            raise PluginValidationError("比较过滤不可用于文本字段")
        if operator == "in":
            if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple, set)):
                raise PluginValidationError("in 过滤值必须是有限列表")
            if not value or len(value) > _MAX_FILTER_IN_VALUES:
                raise PluginQuotaError("in 过滤值数量超过上限")
            value = [field.to_python(item) for item in value]
        elif operator == "is_null":
            if not isinstance(value, bool):
                raise PluginValidationError("is_null 过滤值必须是布尔值")
        else:
            try:
                value = field.to_python(value)
            except (TypeError, ValueError) as exc:
                raise PluginValidationError("过滤值类型无效") from exc
        lookups = {
            "eq": field_name,
            "ne": field_name,
            "in": f"{field_name}__in",
            "lt": f"{field_name}__lt",
            "lte": f"{field_name}__lte",
            "gt": f"{field_name}__gt",
            "gte": f"{field_name}__gte",
            "contains": f"{field_name}__contains",
            "startswith": f"{field_name}__startswith",
            "is_null": f"{field_name}__isnull",
        }
        condition = Q(**{lookups[operator]: value})
        return ~condition if operator == "ne" else condition

    def _predicate_q(
        self,
        grant: PluginModelGrant,
        predicate: DataPredicate,
        allowed_filters: dict[str, frozenset[str]],
        *,
        depth: int = 1,
        leaves: list[int] | None = None,
    ) -> Q:
        """递归构造过滤谓词树对应的 Q 对象，受嵌套深度与叶子数上限约束。

        Raises:
            PluginQuotaError: 嵌套深度或条件数量超限时抛出。
        """
        if depth > _MAX_PREDICATE_DEPTH:
            raise PluginQuotaError("过滤谓词嵌套超过上限")
        leaf_counter = leaves if leaves is not None else [0]
        parts: list[Q] = []
        for child in predicate.children:
            if isinstance(child, DataFilter):
                leaf_counter[0] += 1
                if leaf_counter[0] > _MAX_PREDICATE_LEAVES:
                    raise PluginQuotaError("过滤条件数量超过上限")
                parts.append(self._check_filter_field(grant, child, allowed_filters))
            else:
                parts.append(self._predicate_q(grant, child, allowed_filters, depth=depth + 1, leaves=leaf_counter))
        if predicate.operator == "not":
            return ~parts[0]
        result = Q()
        for part in parts:
            result = result & part if predicate.operator == "and" else result | part
        return result

    def _apply_query(
        self,
        queryset,
        grant: PluginModelGrant,
        query: DataQuery,
        *,
        allowed_filters: dict[str, frozenset[str]] | None = None,
        allowed_ordering: frozenset[str] | None = None,
    ):
        """把分页、过滤、谓词与排序应用到底层查询集上。

        Raises:
            PluginQuotaError: 请求页大小超过声明上限时抛出。
            PluginPermissionError: 排序字段未在清单声明时抛出。
        """
        if query.page_size > grant.max_page_size:
            raise PluginQuotaError("请求页大小超过模型声明上限")
        filter_grants = allowed_filters if allowed_filters is not None else dict(grant.filters)
        for item in query.filters:
            queryset = queryset.filter(self._check_filter_field(grant, item, filter_grants))
        if query.predicate is not None:
            queryset = queryset.filter(self._predicate_q(grant, query.predicate, filter_grants))
        ordering_grants = allowed_ordering if allowed_ordering is not None else frozenset(grant.ordering)
        # 清单允许用 Django 风格的 ``-field`` 声明默认降序；授权只比对字段名，
        # 方向由 DataSort.direction 决定，因此统一剥掉前缀。
        granted_fields = frozenset(str(name).lstrip(_ORDERING_PREFIX) for name in ordering_grants)
        ordering_fields: list[str] = []
        for sort in query.ordering:
            if sort.field not in granted_fields:
                raise PluginPermissionError("排序字段未在清单中声明")
            self._field(self._model(grant), sort.field)
            field_name = sort.field if sort.direction == "asc" else f"{_ORDERING_PREFIX}{sort.field}"
            ordering_fields.append(field_name)
        if ordering_fields:
            queryset = queryset.order_by(*ordering_fields)
        return queryset

    def _record(
        self,
        grant: PluginModelGrant,
        row,
        relations: dict[str, object] | None = None,
        *,
        created: bool = False,
        select: tuple[str, ...] = (),
    ) -> RecordDTO:
        """把 ORM 行投影为 SDK 可安全携带的 RecordDTO。

        Raises:
            PluginPermissionError: 投影字段未在 readable_fields 声明时抛出。
        """
        model = self._model(grant)
        selected = frozenset(select) if select else grant.readable_fields
        if not selected <= grant.readable_fields:
            raise PluginPermissionError("投影字段未在 readable_fields 中声明")
        fields = {
            field_name: _safe_value(self._field_value(model, row, field_name))
            for field_name in sorted(selected - {"id"})
        }
        version = None
        if grant.concurrency.version_field:
            version = int(self._field_value(model, row, grant.concurrency.version_field))
        return RecordDTO(
            key=RecordKey(_key_value(row.pk)),
            fields=fields,
            version=version,
            relations=relations or {},
            created=created,
        )

    def _assign_model_field(self, grant: PluginModelGrant, row, field_name: str, value: Any) -> None:
        """集中通过 Django Field 适配器赋值，插件永不接触动态模型属性。"""
        field = self._field(self._model(grant), field_name)
        if isinstance(field, ForeignKey):
            relations = tuple(
                relation
                for relation in grant.relations
                if relation.direction == "forward"
                and relation.cardinality == "one"
                and relation.local_field == field_name
                and "read" in relation.operations
            )
            if len(relations) != 1:
                raise PluginPermissionError("外键写入缺少唯一的 forward-to-one 关系声明")
            relation = relations[0]
            target_grant = self._target_for_relation(relation)
            target_model = self._model(target_grant)
            if (
                field.remote_field.model is not target_model
                or relation.remote_field != field.target_field.name
            ):
                raise PluginValidationError("外键字段与关系声明不一致")
            if value is None:
                if not field.null:
                    raise PluginValidationError("非空外键不得写入空值")
                row.__dict__[field.attname] = None
                return
            target = self._visible_queryset(target_grant).filter(
                **{relation.remote_field: value},
            ).first()
            if target is None:
                raise PluginPermissionError("外键目标不存在或不在当前作用域")
            row.__dict__[field.attname] = field.target_field.value_from_object(target)
            return
        if isinstance(field, RelatedField):
            raise PluginPermissionError("仅允许声明的 forward-to-one 外键写入")
        field.save_form_data(row, value)

    def _creation_values(
        self,
        grant: PluginModelGrant,
        values: dict[str, Any],
    ) -> dict[str, Any]:
        """把声明的 forward 关系 ID 翻译为 Django attname 关键字参数。"""

        model = self._model(grant)
        probe = model()
        prepared = dict(values)
        for field_name, value in tuple(values.items()):
            field = self._field(model, field_name)
            if not isinstance(field, ForeignKey):
                continue
            self._assign_model_field(grant, probe, field_name, value)
            prepared.pop(field_name)
            prepared[field.attname] = field.value_from_object(probe)
        return prepared

    def _page(self, queryset, grant: PluginModelGrant, query: DataQuery, *, include: tuple[RelationPath, ...] = ()) -> PageDTO:
        """对查询集分页并组装 PageDTO，按需展开关联。"""
        total = queryset.count()
        start = (query.page - 1) * query.page_size
        rows = list(self._project(queryset, grant, query.select)[start:start + query.page_size])
        records = [self._record(grant, row, select=query.select) for row in rows]
        if include and records:
            records = self._expand_relations(records, grant, include, _ExpansionBudget())
        return PageDTO(records=tuple(records), total=total, page=query.page, page_size=query.page_size)

    def _relation(self, grant: PluginModelGrant, name: str) -> RelationGrant:
        """按名称返回已声明且可读的关系，未声明或不可读时抛出权限错误。"""
        for relation in grant.relations:
            if relation.name == name:
                if "read" not in relation.operations:
                    raise PluginPermissionError("关系未声明读取操作")
                return relation
        raise PluginPermissionError("关系名称未在清单中声明")

    def _target_for_relation(self, relation: RelationGrant) -> PluginModelGrant:
        """返回关系目标模型的授权，并校验其具备对应的读取操作。"""
        target = self._grants.get(relation.target)
        if target is None:
            raise PluginPermissionError("关系目标模型未获授权")
        required_operation = "get" if relation.cardinality == "one" else "list"
        self._require_operation(target, required_operation)
        return target

    def _relation_rows(self, parent_records: list[RecordDTO], source: PluginModelGrant, relation: RelationGrant):
        """按关系声明批量拉取目标行并按父记录键分组。

        Raises:
            PluginQuotaError: 展开行数或单条关联记录数超限时抛出。
            PluginConflictError: 一对一关系返回多条记录时抛出。
        """
        target = self._target_for_relation(relation)
        source_model = self._model(source)
        target_model = self._model(target)
        source_rows = self._visible_queryset(source).filter(pk__in=[record.key.id for record in parent_records])
        source_by_key = {_key_value(row.pk): row for row in source_rows}
        local_values: list[Any] = []
        parent_value: dict[str | int, Any] = {}
        for record in parent_records:
            row = source_by_key.get(record.key.id)
            if row is None:
                continue
            value = self._field_value(source_model, row, relation.local_field)
            parent_value[record.key.id] = value
            if value is not None:
                local_values.append(value)
        if not local_values:
            return target, {record.key.id: [] for record in parent_records}
        queryset = self._visible_queryset(target).filter(**{f"{relation.remote_field}__in": local_values})
        if relation.ordering:
            queryset = queryset.order_by(*relation.ordering)
        rows = list(queryset[:_MAX_EXPANDED_RELATION_ROWS + 1])
        if len(rows) > _MAX_EXPANDED_RELATION_ROWS:
            raise PluginQuotaError("关联展开记录数超过 500 条上限")
        grouped: dict[Any, list[object]] = defaultdict(list)
        for row in rows:
            grouped[self._field_value(target_model, row, relation.remote_field)].append(row)
        result: dict[str | int, list[object]] = {}
        for record in parent_records:
            matches = grouped.get(parent_value.get(record.key.id), [])
            if len(matches) > relation.max_page_size:
                raise PluginQuotaError("单条关联记录数超过关系声明上限")
            if relation.cardinality == "one" and len(matches) > 1:
                raise PluginConflictError("一对一关系返回多条记录")
            result[record.key.id] = matches
        return target, result

    def _expand_relations(
        self,
        records: list[RecordDTO],
        grant: PluginModelGrant,
        paths: tuple[RelationPath, ...],
        budget: _ExpansionBudget,
    ) -> list[RecordDTO]:
        """按关系路径递归展开记录关联，受总行数预算约束。"""
        grouped_paths: dict[str, list[tuple[str, ...]]] = defaultdict(list)
        for path in paths:
            grouped_paths[path.segments[0]].append(path.segments[1:])
        decorated = list(records)
        for name, tails in grouped_paths.items():
            relation = self._relation(grant, name)
            target, rows_by_parent = self._relation_rows(decorated, grant, relation)
            target_records_by_parent: dict[str | int, list[RecordDTO]] = {}
            all_targets: list[RecordDTO] = []
            for record in decorated:
                target_records = [self._record(target, row) for row in rows_by_parent[record.key.id]]
                target_records_by_parent[record.key.id] = target_records
                all_targets.extend(target_records)
            budget.consume(len(all_targets))
            next_paths = tuple(RelationPath(tail) for tail in tails if tail)
            if all_targets and next_paths:
                expanded_targets = self._expand_relations(all_targets, target, next_paths, budget)
                iterator = iter(expanded_targets)
                for record in decorated:
                    target_records_by_parent[record.key.id] = [
                        next(iterator) for _item in target_records_by_parent[record.key.id]
                    ]
            rebuilt: list[RecordDTO] = []
            for record in decorated:
                relation_values = dict(record.relations)
                targets = target_records_by_parent[record.key.id]
                if relation.cardinality == "one":
                    relation_values[name] = targets[0] if targets else None
                else:
                    relation_values[name] = PageDTO(
                        records=tuple(targets), total=len(targets), page=1,
                        page_size=relation.max_page_size,
                    )
                rebuilt.append(RecordDTO(record.key, record.fields, record.version, relation_values))
            decorated = rebuilt
        return decorated

    def _project(self, queryset, grant, select):
        if not select:
            return queryset
        fields = set(select)
        if not fields <= grant.readable_fields:
            raise PluginPermissionError("投影字段未在 readable_fields 中声明")
        fields.discard("id")
        if grant.concurrency.version_field:
            fields.add(grant.concurrency.version_field)
        model = queryset.model
        return queryset.only(model._meta.pk.name, *(self._field(model, name).name for name in fields))

    def _get_for_update(self, grant, request):
        from .data_transactions import assert_data_transaction_owner, is_plugin_data_transaction_active

        self._require_operation(grant, "update")
        if not is_plugin_data_transaction_active():
            raise PluginValidationError("锁定读取需要活动数据事务")
        assert_data_transaction_owner(self._plugin_id, self._identity)
        return self._get(grant, request, lock=True)

    def _get(self, grant: PluginModelGrant, request: object, *, lock=False) -> RecordDTO | None:
        """按主键读取单条记录，可选展开关联；不存在时返回 None。"""
        self._require_operation(grant, "get")
        if not isinstance(request, _RecordOperation) or request.payload is not None:
            raise PluginValidationError("读取记录请求无效")
        queryset = self._project(self._visible_queryset(grant), grant, request.select)
        if lock:
            queryset = queryset.select_for_update()
        row = queryset.filter(pk=request.key.id).first()
        if row is None:
            return None
        record = self._record(grant, row, select=request.select)
        return self._expand_relations([record], grant, request.include, _ExpansionBudget())[0] if request.include else record

    def _list(self, grant: PluginModelGrant, request: object) -> PageDTO:
        """按查询条件分页列出记录。"""
        self._require_operation(grant, "list")
        if not isinstance(request, DataQuery):
            raise PluginValidationError("列表查询请求无效")
        queryset = self._apply_query(self._visible_queryset(grant), grant, request)
        return self._page(queryset, grant, request, include=request.include)

    def _path_page(self, grant, request):
        """Page direct children or flat paths within an authorized data query."""
        from django.db.models import CharField, IntegerField
        from django.db.models.functions import Lower, Reverse, StrIndex, Substr

        self._require_operation(grant, "list")
        if type(request) is not tuple or len(request) not in (8, 9):
            raise PluginValidationError("路径查询无效")
        query, field, size, prefix, recursive, summary, search, extensions = request[:8]
        mime_field = request[8] if len(request) == 9 else ""
        if (not isinstance(query, DataQuery) or type(prefix) is not str or len(prefix) > 1024
                or type(field) is not str or type(size) is not str or type(search) is not str or len(search) > 500
                or type(recursive) is not bool or type(summary) is not bool or type(extensions) is not bool
                or type(mime_field) is not str or (mime_field and not extensions)
                or query.include or query.ordering or (prefix and not prefix.endswith("/"))):
            raise PluginValidationError("路径查询无效")
        selected = {field, size, *query.select}
        if mime_field:
            selected.add(mime_field)
        if any("__" in name for name in selected) or not selected <= grant.readable_fields:
            raise PluginPermissionError("路径查询包含未声明字段")
        if field not in {name.lstrip("-") for name in grant.ordering}:
            raise PluginPermissionError("路径排序未授权")
        model = self._model(grant)
        path_column, size_column = self._field(model, field), self._field(model, size)
        if (not path_column.concrete or path_column.is_relation or path_column.null
                or path_column.get_internal_type() not in _TEXT_FIELD_TYPES
                or not size_column.concrete or size_column.is_relation
                or not isinstance(size_column, IntegerField)):
            raise PluginValidationError("路径字段类型无效")
        if mime_field:
            mime_column = self._field(model, mime_field)
            if not mime_column.concrete or mime_column.is_relation or mime_column.get_internal_type() not in _TEXT_FIELD_TYPES:
                raise PluginValidationError("格式字段类型无效")
        operators = dict(grant.filters).get(field, ())
        if "startswith" not in operators or (search and "contains" not in operators):
            raise PluginPermissionError("路径筛选未授权")
        base = self._apply_query(self._visible_queryset(grant), grant, query).order_by()
        stats = base.aggregate(files=Count("pk"), bytes=Sum(size, default=0)) if summary else {}
        if extensions:
            paths = base.annotate(_rev=Reverse(field)).annotate(
                _dot=StrIndex("_rev", Value(".")), _sep=StrIndex("_rev", Value("/")))
            groups = paths.annotate(extension=Case(
                When(Q(_sep=0) | Q(_sep__gt=F("_dot")), _dot__range=(2, 32),
                     then=Lower(Reverse(Substr("_rev", 1, F("_dot") - 1)))),
                default=Value(""), output_field=CharField(),
            ))
            keys = ("extension", mime_field) if mime_field else ("extension",)
            groups = groups.values(*keys).annotate(count=Count("pk")).order_by("-count", *keys)
            limit = 64 if mime_field else 32
            rows = list(groups[:limit + 1])
            stats["formats"] = [
                {"extension": row["extension"], "count": row["count"],
                 **({"mime_type": row[mime_field] or ""} if mime_field else {})}
                for row in rows[:limit]
            ]
            stats["formats_truncated"] = len(rows) > limit
        offset = (query.page - 1) * query.page_size
        if prefix:
            base = base.filter(**{field + "__startswith": prefix}).annotate(
                _parent_path=Substr(field, 1, len(prefix))).filter(_parent_path=prefix)
        directories = []
        count = 0
        if not recursive:
            paths = base.annotate(_slash=StrIndex(Substr(field, len(prefix) + 1), Value("/"))).annotate(
                _folder=Case(
                    When(_slash__gt=0, then=Substr(field, 1, len(prefix) + F("_slash") - 1)),
                    default=Value(None), output_field=CharField(),
                ))
            folder_filter, file_filter = Q(_slash__gt=0), Q(_slash=0)
            if search:
                folder_filter &= Q(_folder__icontains=search)
                file_filter &= Q(**{field + "__icontains": search})
            counts = paths.aggregate(
                directories=Count("_folder", filter=folder_filter, distinct=True),
                files=Count("pk", filter=file_filter),
            )
            count, file_count = counts["directories"], counts["files"]
            if offset < count:
                folders = paths.filter(folder_filter).values_list("_folder", flat=True).distinct().order_by("_folder")
                directories = list(folders[offset:offset + query.page_size])
            base = paths.filter(file_filter)
        else:
            if search:
                base = base.filter(**{field + "__icontains": search})
            file_count = base.count()
        start = max(0, offset - count)
        length = query.page_size - len(directories)
        rows = base.order_by(field, "pk")[start:start + length] if length and start < file_count else ()
        return directories, tuple(self._record(grant, row, select=query.select) for row in rows), count + file_count, stats

    def _create_many(self, grant, request):
        self._require_operation(grant, "create")
        self._require_operation(grant, "create_many")
        if type(request) is not tuple or not 1 <= len(request) <= 200 or not self._has_durable_idempotency_constraint(grant):
            raise PluginValidationError("批量创建请求无效")
        model = self._model(grant)
        field = grant.concurrency.idempotency_field
        pending = {}
        for entry in request:
            if type(entry) is not tuple or len(entry) != 2 or type(entry[0]) is not str:
                raise PluginValidationError("创建记录请求无效")
            key, record = entry
            if not isinstance(record, CreateRecord):
                raise PluginValidationError("创建记录请求无效")
            key = self._idempotency_key(key)
            values = self._validate_mutable_values(grant, dict(record.values), allow_scope_fields=True)
            values = self._scope_create_values(grant, values)
            values[field] = key
            if pending.setdefault(key, values) != values:
                raise PluginConflictError("幂等键冲突")
        try:
            with transaction.atomic():
                model._default_manager.bulk_create([
                    model(**self._creation_values(grant, values)) for values in pending.values()
                ], batch_size=200, ignore_conflicts=True)
                rows = self._visible_queryset(grant).filter(**{field + "__in": tuple(pending)})
                for row in rows:
                    values = pending.pop(self._field_value(model, row, field), None)
                    if values is None or any(self._field_value(model, row, name) != value for name, value in values.items()):
                        raise PluginConflictError("幂等键冲突")
                if pending:
                    raise PluginConflictError("批量创建记录冲突")
        except IntegrityError as exc:
            raise PluginConflictError("批量创建记录冲突") from exc
        _LOG.info("plugin data write plugin=%s model=%s operation=create_many count=%s", self._plugin_id, grant.name, len(request))
        return len(request)

    def _count(self, grant: PluginModelGrant, request: object) -> int:
        """按查询条件统计记录总数。"""
        self._require_operation(grant, "count")
        if not isinstance(request, DataQuery):
            raise PluginValidationError("计数查询请求无效")
        return int(self._apply_query(self._visible_queryset(grant), grant, request).count())

    def _related(self, grant: PluginModelGrant, request: object) -> PageDTO | RecordDTO | None:
        """读取某条记录指定关系的关联数据，按基数返回单条或分页。"""
        self._require_operation(grant, "get")
        if not isinstance(request, tuple) or len(request) != 3:
            raise PluginValidationError("关系查询请求无效")
        key, relation_name, query = request
        if not isinstance(key, RecordKey) or not isinstance(relation_name, str) or not isinstance(query, DataQuery):
            raise PluginValidationError("关系查询请求无效")
        source = self._visible_queryset(grant).filter(pk=key.id).first()
        if source is None:
            return None
        relation = self._relation(grant, relation_name)
        target = self._target_for_relation(relation)
        source_value = self._field_value(self._model(grant), source, relation.local_field)
        if source_value is None:
            return None if relation.cardinality == "one" else PageDTO((), 0, query.page, query.page_size)
        relation_filters = dict(relation.filters)
        target_filters = dict(target.filters)
        allowed_filters = {
            name: operators
            for name, operators in relation_filters.items()
            if name in target_filters and operators <= target_filters[name]
        }
        # 关系与目标的排序授权都可能带 ``-field`` 前缀；授权判定只比对字段名，
        # 方向仍由 DataSort.direction 决定。
        relation_order_fields = {
            str(name).lstrip(_ORDERING_PREFIX) for name in relation.ordering
        }
        target_order_fields = {
            str(name).lstrip(_ORDERING_PREFIX) for name in target.ordering
        }
        allowed_ordering = frozenset(relation_order_fields & target_order_fields)
        queryset = self._visible_queryset(target).filter(**{relation.remote_field: source_value})
        queryset = self._apply_query(
            queryset, target, query,
            allowed_filters=allowed_filters,
            allowed_ordering=allowed_ordering,
        )
        if relation.cardinality == "one":
            rows = list(queryset[:2])
            if len(rows) > 1:
                raise PluginConflictError("一对一关系返回多条记录")
            return self._record(target, rows[0]) if rows else None
        if query.page_size > relation.max_page_size:
            raise PluginQuotaError("请求页大小超过关系声明上限")
        return self._page(queryset, target, query, include=query.include)

    @staticmethod
    def _idempotency_key(value: str) -> str:
        """校验并归一化幂等键长度。"""
        key = str(value or "").strip()
        if not 1 <= len(key) <= 128:
            raise PluginValidationError("幂等键无效")
        return key

    def _has_durable_idempotency_constraint(self, grant: PluginModelGrant) -> bool:
        """判断幂等字段是否带有持久化的唯一约束。"""
        field_name = grant.concurrency.idempotency_field
        if not field_name:
            return False
        model = self._model(grant)
        field = self._field(model, field_name)
        if bool(field.unique):
            return True
        required_fields = {field_name}
        if grant.scope.kind in {"user", "user_project"}:
            required_fields.add(grant.scope.user_field)
        if grant.scope.kind in {"project", "user_project"}:
            required_fields.add(grant.scope.project_field)
        unique_together = tuple(tuple(item) for item in model._meta.unique_together)
        constraints = tuple(
            tuple(constraint.fields or ())
            for constraint in model._meta.constraints
            if isinstance(constraint, UniqueConstraint)
        )
        return any(
            field_name in fields and set(fields) <= required_fields
            for fields in (*unique_together, *constraints)
        )

    def _existing_idempotent_record(
        self,
        grant: PluginModelGrant,
        key: str,
        *,
        for_update: bool = False,
    ):
        """按幂等键查找既有记录，可选加行锁。

        Raises:
            PluginValidationError: 未声明带唯一约束的幂等字段时抛出。
        """
        field_name = grant.concurrency.idempotency_field
        if not field_name or not self._has_durable_idempotency_constraint(grant):
            raise PluginValidationError("创建和写入必须声明带唯一约束的幂等字段")
        queryset = self._visible_queryset(grant)
        if for_update:
            queryset = queryset.select_for_update()
        return queryset.filter(**{field_name: key}).first()

    def _idempotent_result_or_conflict(
        self, grant: PluginModelGrant, row, values: dict[str, Any], *, select: tuple[str, ...] = (),
    ) -> RecordDTO:
        """比对既有记录字段与本次写入，一致返回回执，否则抛出冲突。"""
        model = self._model(grant)
        for name, value in values.items():
            if self._field_value(model, row, name) != value:
                raise PluginConflictError("幂等键已被不同请求使用")
        return self._record(grant, row, select=select)

    def _create(self, grant: PluginModelGrant, request: object) -> RecordDTO:
        """幂等创建一条记录，命中既有幂等记录时返回其回执。"""
        self._require_operation(grant, "create")
        if not isinstance(request, _RecordOperation) or not isinstance(request.payload, CreateRecord):
            raise PluginValidationError("创建记录请求无效")
        key = self._idempotency_key(request.idempotency_key)
        values = self._validate_mutable_values(grant, dict(request.payload.values), allow_scope_fields=True)
        values = self._scope_create_values(grant, values)
        if request.key.id != "new":
            primary_key = self._model(grant)._meta.pk
            if not isinstance(primary_key, UUIDField):
                raise PluginValidationError(
                    "仅 UUID 主键模型允许调用方指定创建主键"
                )
            try:
                primary_key_value = UUID(str(request.key.id))
                normalized_key = str(primary_key_value)
            except (AttributeError, TypeError, ValueError) as error:
                raise PluginValidationError("调用方创建主键无效") from error
            if normalized_key != request.key.id:
                raise PluginValidationError("调用方创建主键无效")
            values[primary_key.name] = primary_key_value
        values[grant.concurrency.idempotency_field] = key
        with transaction.atomic():
            existing = self._existing_idempotent_record(grant, key)
            if existing is not None:
                return self._idempotent_result_or_conflict(grant, existing, values, select=request.select)
            try:
                with transaction.atomic():
                    row = self._model(grant)._default_manager.create(
                        **self._creation_values(grant, values),
                    )
            except IntegrityError as exc:
                existing = self._existing_idempotent_record(grant, key)
                if existing is not None:
                    return self._idempotent_result_or_conflict(grant, existing, values, select=request.select)
                raise PluginConflictError("创建记录发生并发冲突") from exc
        _LOG.info("plugin data write plugin=%s model=%s operation=create", self._plugin_id, grant.name)
        return self._record(grant, row, created=True, select=request.select)

    def _locked_row(self, grant: PluginModelGrant, key: RecordKey):
        """加行锁读取记录，不存在时抛出未找到错误。"""
        row = self._visible_queryset(grant).select_for_update().filter(pk=key.id).first()
        if row is None:
            raise PluginNotFoundError()
        return row

    def _require_expected_version(self, grant: PluginModelGrant, row, expected_version: int | None) -> None:
        """乐观并发校验：记录当前版本必须等于期望版本。"""
        field_name = grant.concurrency.version_field
        if not field_name:
            return
        if expected_version is None:
            raise PluginValidationError("该记录更新必须提供 expected_version")
        if int(self._field_value(self._model(grant), row, field_name)) != int(expected_version):
            raise PluginConflictError("记录版本已变化")

    def _save_updated_row(
        self,
        grant: PluginModelGrant,
        row,
        update_fields: Iterable[str],
    ) -> None:
        """保存更新，同时保留 Django ``auto_now`` 字段的自动刷新语义。"""

        model = self._model(grant)
        fields = list(dict.fromkeys(update_fields))
        for field in model._meta.concrete_fields:
            if (
                isinstance(field, DateField)
                and field.auto_now
                and field.name not in fields
            ):
                fields.append(field.name)
        row.save(update_fields=fields)

    def _update(self, grant: PluginModelGrant, request: object) -> RecordDTO:
        """乐观并发更新一条记录的可写字段并递增版本。"""
        self._require_operation(grant, "update")
        if not isinstance(request, _RecordOperation) or not isinstance(request.payload, UpdateRecord):
            raise PluginValidationError("更新记录请求无效")
        changes = self._validate_mutable_values(grant, dict(request.payload.changes), allow_scope_fields=False)
        with transaction.atomic():
            row = self._locked_row(grant, request.key)
            self._require_expected_version(grant, row, request.expected_version)
            for name, value in changes.items():
                self._assign_model_field(grant, row, name, value)
            update_fields = list(changes)
            if grant.concurrency.version_field:
                version_name = grant.concurrency.version_field
                self._assign_model_field(
                    grant, row, version_name,
                    int(self._field_value(self._model(grant), row, version_name)) + 1,
                )
                update_fields.append(version_name)
            self._save_updated_row(grant, row, update_fields)
        _LOG.info("plugin data write plugin=%s model=%s operation=update", self._plugin_id, grant.name)
        return self._record(grant, row, select=request.select)

    def _delete_many(self, grant: PluginModelGrant, request: object) -> None:
        self._require_operation(grant, "delete")
        if (grant.concurrency.version_field or type(request) is not tuple
                or not 1 <= len(request) <= 500 or any(type(key) is not RecordKey for key in request)):
            raise PluginValidationError("批量删除仅支持 1 至 500 条无版本记录")
        ids = tuple(key.id for key in request)
        with transaction.atomic():
            rows = self._visible_queryset(grant).filter(pk__in=ids)
            locked = tuple(rows.order_by("pk").select_for_update().values_list("pk", flat=True))
            if len(locked) != len(ids):
                raise PluginNotFoundError()
            _, counts = rows.delete()
            if counts.get(self._model(grant)._meta.label, 0) != len(ids):
                raise PluginConflictError("批量删除记录数不一致")
        _LOG.info("plugin data write plugin=%s model=%s operation=delete_many count=%s",
                  self._plugin_id, grant.name, len(ids))

    def _delete(self, grant: PluginModelGrant, request: object) -> None:
        """删除一条记录，删除前校验期望版本。"""
        self._require_operation(grant, "delete")
        if not isinstance(request, _RecordOperation) or request.payload is not None:
            raise PluginValidationError("删除记录请求无效")
        with transaction.atomic():
            row = self._locked_row(grant, request.key)
            self._require_expected_version(grant, row, request.expected_version)
            row.delete()
        _LOG.info("plugin data write plugin=%s model=%s operation=delete", self._plugin_id, grant.name)
        return None

    def _upsert(self, grant: PluginModelGrant, request: object) -> RecordDTO:
        """按幂等键存在则更新、不存在则创建，返回带 created 标志的回执。"""
        self._require_operation(grant, "upsert")
        if not isinstance(request, _RecordOperation) or not isinstance(request.payload, CreateRecord):
            raise PluginValidationError("upsert 请求无效")
        key = self._idempotency_key(request.idempotency_key)
        values = self._validate_mutable_values(grant, dict(request.payload.values), allow_scope_fields=True)
        values = self._scope_create_values(grant, values)
        values[grant.concurrency.idempotency_field] = key
        with transaction.atomic():
            row = self._existing_idempotent_record(grant, key, for_update=True)
            created = row is None
            if row is None:
                try:
                    with transaction.atomic():
                        row = self._model(grant)._default_manager.create(
                            **self._creation_values(grant, values),
                        )
                except IntegrityError as exc:
                    row = self._existing_idempotent_record(
                        grant,
                        key,
                        for_update=True,
                    )
                    if row is None:
                        raise PluginConflictError("upsert 创建发生并发冲突") from exc
                    created = False
            if not created:
                for name, value in values.items():
                    if name in grant.writable_fields and name not in {grant.scope.user_field, grant.scope.project_field}:
                        self._assign_model_field(grant, row, name, value)
                row.save()
        _LOG.info("plugin data write plugin=%s model=%s operation=upsert", self._plugin_id, grant.name)
        return self._record(grant, row, created=created, select=request.select)

    @staticmethod
    def _restricted_uuid(value: object) -> UUID:
        """把字符串解析为规范 UUID，非法或非规范形式时抛出校验错误。"""
        if type(value) is not str or len(value) != 36:
            raise PluginValidationError("restricted count requires canonical UUID arguments")
        try:
            result = UUID(value)
        except ValueError:
            raise PluginValidationError("restricted count requires canonical UUID arguments") from None
        if str(result) != value or result.int == 0:
            raise PluginValidationError("restricted count requires canonical UUID arguments")
        return result

    def _restricted_model(self, model_name: str, fields: dict[str, str]):
        """按编译期固定的模型名与字段类型解析受限计数所需的归属模型。

        模型名经编译、同插件且绑定到已评审的审批；调用方不提供模型或字段名。

        Raises:
            PluginUnavailableError: 模型未注册时抛出。
            PluginValidationError: 字段类型与声明不符时抛出。
        """
        # 模型名经编译、同插件且绑定到已评审的审批；调用方不提供模型或字段名。
        model = PluginModelRegistry.get(self._plugin_id, model_name)
        if model is None:
            raise PluginUnavailableError("restricted count ownership model is not registered")
        for name, kind in fields.items():
            field = self._field(model, name)
            if kind == "uuid" and not isinstance(field, UUIDField):
                raise PluginValidationError("restricted count ownership field must be UUID")
            if kind == "int" and field.get_internal_type() not in {"IntegerField", "BigIntegerField", "PositiveIntegerField", "PositiveBigIntegerField", "AutoField", "BigAutoField"}:
                raise PluginValidationError("restricted count actor field must be integer")
            if kind == "text" and field.get_internal_type() not in _TEXT_FIELD_TYPES:
                raise PluginValidationError("restricted count role field must be text")
        return model

    def _restricted_actor_authorized(self, permission: str) -> bool:
        """基于宿主派生的真实用户身份判断其是否拥有指定权限。

        真实用户身份与权限均由宿主派生，绝不接受来自查询参数或插件提供的
        actor 上下文。

        Args:
            permission: 待校验的权限码。

        Returns:
            最终用户存在且拥有该权限时返回 True。
        """
        # 真实用户身份与权限均由宿主派生，绝不接受来自查询参数或插件提供的 actor 上下文。
        actor = self._identity.final_user_id
        if type(actor) is not int or actor <= 0 or not permission.startswith("plugin." + self._plugin_id + "."):
            return False
        from src.apps.user_manager.models import User
        from src.apps.core.authz.service import default_authorization_service
        user = User.objects.filter(id=actor, disable=False).first()
        return user is not None and default_authorization_service.check_user_permission(user, permission)

    def _restricted_count_audit(self, grant, definition, *, outcome: str,
                                resource_id: str = "", scope_id: str = "", owner_id: str = "", count: int | None = None) -> None:
        """登记受限计数查询的审计记录，并延迟到数据事务结束后落盘。"""
        from src.apps.plugin.core.data_transactions import defer_until_data_transaction_finished
        from src.apps.core.audit.actions import write_registered_audit
        payload = {
            "plugin_id": self._plugin_id, "model": grant.name, "query": definition.name,
            "invocation_id": self._identity.invocation_id, "outcome": outcome,
            "resource_id": resource_id, "scope_id": scope_id, "owner_id": owner_id,
        }
        if count is not None:
            payload["count"] = count
        # 计数可能在外层事务回滚之前就已送达。审计要在该事务的提交/回滚结果之外登记。
        key = hashlib.sha256(json.dumps(payload, sort_keys=True).encode()).hexdigest()
        def emit(attempt_count=1, truncated=False):
            """写入一条受限计数审计记录。"""
            write_registered_audit(action_id="plugin.data.restricted_count",
                actor=self._identity.final_user_id, payload={**payload, "attempt_count":attempt_count, "truncated":truncated})
        if not defer_until_data_transaction_finished(self._plugin_id, self._identity, "restricted-count:" + key, emit):
            emit()
        _LOG.info("restricted data count plugin=%s model=%s query=%s actor=%s invocation=%s outcome=%s",
                  self._plugin_id, grant.name, definition.name, self._identity.final_user_id,
                  self._identity.invocation_id, outcome)

    def _restricted_count(self, grant: PluginModelGrant, definition: NamedQueryGrant, request: NamedQueryRequest) -> ScalarResultDTO:
        """执行受限计数查询：严格校验归属、权限与作用域后返回标量计数。

        仅当精确绑定描述符的审批 ID 存在时受限计数才会在运行时编译中存活，
        无需 list 授权。

        Raises:
            PluginValidationError: 过滤形状或参数不符时抛出。
            PluginPermissionError: 归属、权限或作用域校验失败时抛出。
        """
        guard = definition.restricted_count
        assert guard is not None
        resource_id = owner_id = scope_id = ""
        try:
            predicate = request.filters
            if (request.related_filters or set(request.parameters) != {"owner_id", "scope_id"}
                    or type(predicate) is not DataPredicate or predicate.operator != "and"
                    or len(predicate.children) != 1 or type(predicate.children[0]) is not DataFilter
                    or len(definition.filters) != 1):
                raise PluginValidationError("restricted count requires exact ownership and single equality")
            filter_item = predicate.children[0]
            filter_field, operators = definition.filters[0]
            if (filter_item.field != filter_field or filter_item.operator != "eq"
                    or operators != frozenset({"eq"}) or definition.aggregate != "count"
                    or definition.field != "id" or definition.result != "scalar" or definition.group_fields):
                raise PluginPermissionError("restricted count operation not authorized")
            resource = self._restricted_uuid(filter_item.value)
            owner = self._restricted_uuid(request.parameters["owner_id"])
            scope = self._restricted_uuid(request.parameters["scope_id"])
            resource_id, owner_id, scope_id = str(resource), str(owner), str(scope)
            if not self._restricted_actor_authorized(guard.required_permission):
                raise PluginPermissionError("restricted count operation not authorized")
            if self._identity.project_ids and scope_id not in self._identity.project_ids:
                raise PluginPermissionError("restricted count operation not authorized")
            reference = self._restricted_model(guard.reference_model, {"id":"uuid",
                guard.reference_owner_field:"uuid", guard.reference_scope_field:"uuid"})
            owner_model = self._restricted_model(guard.owner_model, {"id":"uuid", guard.owner_scope_field:"uuid"})
            scope_model = self._restricted_model(guard.scope_model, {"id":"uuid", guard.scope_owner_user_field:"int"})
            membership = self._restricted_model(guard.membership_model, {
                guard.membership_scope_field:"uuid", guard.membership_user_field:"int", guard.membership_role_field:"text"})
            actor = self._identity.final_user_id
            if not (scope_model._default_manager.filter(pk=scope, **{guard.scope_owner_user_field:actor}).exists()
                    or scope_model._default_manager.filter(pk=scope).exists() and membership._default_manager.filter(**{
                        guard.membership_scope_field:scope, guard.membership_user_field:actor,
                        guard.membership_role_field + "__in":guard.membership_roles}).exists()):
                raise PluginPermissionError("restricted count operation not authorized")
            if not owner_model._default_manager.filter(pk=owner, **{guard.owner_scope_field:scope}).exists():
                raise PluginPermissionError("restricted count operation not authorized")
            if not reference._default_manager.filter(pk=resource, **{
                guard.reference_owner_field:owner, guard.reference_scope_field:scope}).exists():
                raise PluginPermissionError("restricted count operation not authorized")
            # 只有这个签名过的字段允许仅作过滤使用。不要放宽常规的
            # _check_filter_field，也不要通过普通 list 暴露这个隐藏 UUID。
            model = self._model(grant)
            if not isinstance(self._field(model, filter_field), UUIDField):
                raise PluginValidationError("restricted count reference filter must be UUID")
            count = int(model._default_manager.filter(**{filter_field:resource}).count())
            self._restricted_count_audit(grant, definition, outcome="allowed", resource_id=resource_id,
                                         owner_id=owner_id, scope_id=scope_id, count=count)
            return ScalarResultDTO(name=definition.name, value=count)
        except (PluginPermissionError, PluginValidationError):
            self._restricted_count_audit(grant, definition, outcome="denied", resource_id=resource_id,
                                         owner_id=owner_id, scope_id=scope_id)
            raise

    def _query_grouped(self, grant: PluginModelGrant, requests: object) -> PageDTO:
        self._require_operation(grant, "list")
        if type(requests) is not tuple or not 1 <= len(requests) <= 16 or any(
            type(item) is not NamedQueryRequest or type(item.name) is not str
            or item.parameters or item.related_filters for item in requests
        ):
            raise PluginValidationError("分组统计请求无效")
        definitions = {item.name: item for item in grant.named_queries}
        first = definitions.get(requests[0].name)
        aggregates = {}
        classes = {"count": Count, "min": Min, "max": Max, "sum": Sum}
        for item in requests:
            definition = definitions.get(item.name)
            if (definition is None or definition.restricted_count is not None
                    or definition.result != "scalar" or not definition.group_fields
                    or definition.group_fields != first.group_fields or definition.filters != first.filters
                    or definition.max_groups != first.max_groups or item.filters != requests[0].filters
                    or item.name in first.group_fields or item.name in aggregates):
                raise PluginPermissionError("分组统计必须使用同一范围的已授权查询")
            aggregates[item.name] = classes[definition.aggregate](definition.field)
        query = DataQuery(predicate=requests[0].filters)
        queryset = self._apply_query(
            self._visible_queryset(grant), grant, query,
            allowed_filters=dict(first.filters), allowed_ordering=frozenset(),
        )
        rows = list(queryset.order_by().values(*first.group_fields).annotate(**aggregates)[:first.max_groups + 1])
        if len(rows) > first.max_groups:
            raise PluginQuotaError("命名查询分组数超过声明上限")
        records = tuple(
            RecordDTO(key=RecordKey(str(i)), fields={key: _safe_value(value) for key, value in row.items()})
            for i, row in enumerate(rows, start=1)
        )
        return PageDTO(records=records, total=len(records), page=1, page_size=first.max_groups)

    def _query_named(self, grant: PluginModelGrant, request: object) -> ScalarResultDTO | PageDTO:
        """执行清单声明的命名查询，返回标量结果或分页结果。

        Raises:
            PluginValidationError: 请求或关系筛选无效时抛出。
            PluginPermissionError: 命名查询名称未声明或参数未授权时抛出。
        """
        if not isinstance(request, NamedQueryRequest):
            raise PluginValidationError("命名查询请求无效")
        if (not isinstance(request.related_filters, tuple) or len(request.related_filters) > 4
                or any(type(item) is not RelationFilter or not isinstance(item.filters, tuple)
                    or not 1 <= len(item.filters) <= 8 for item in request.related_filters)):
            raise PluginValidationError('关系筛选数量或类型无效')
        definition = next((item for item in grant.named_queries if item.name == request.name), None)
        if definition is None:
            raise PluginPermissionError("命名查询名称未在清单中声明")
        if definition.restricted_count is not None:
            # 仅当精确绑定描述符的审批 ID 存在时，受限计数才会在运行时编译中存活。无需 list 授权。
            return self._restricted_count(grant, definition, request)
        self._require_operation(grant, "list")
        if request.parameters:
            raise PluginPermissionError("命名查询不接受未声明参数")
        query = DataQuery(predicate=request.filters) if request.filters is not None else DataQuery()
        queryset = self._apply_query(
            self._visible_queryset(grant), grant, query,
            allowed_filters=dict(definition.filters), allowed_ordering=frozenset(),
        )
        for related in request.related_filters:
            relation = self._relation(grant, related.relation)
            target = self._target_for_relation(relation)
            target_rows = self._apply_query(self._visible_queryset(target), target,
                DataQuery(filters=related.filters, page_size=1),
                allowed_filters=dict(relation.filters), allowed_ordering=frozenset())
            queryset = queryset.filter(**{f'{relation.local_field}__in': target_rows.values(relation.remote_field)})
        if definition.result == "page":
            return self._page(queryset, grant, query)
        aggregate_classes = {"count": Count, "min": Min, "max": Max, "sum": Sum}
        aggregate = aggregate_classes[definition.aggregate](definition.field)
        if not definition.group_fields:
            value = queryset.aggregate(value=aggregate)["value"]
            safe_value = _safe_value(value)
            if not isinstance(safe_value, (int, float, str, bool)) and safe_value is not None:
                raise PluginValidationError("命名查询结果类型不受支持")
            return ScalarResultDTO(name=definition.name, value=safe_value)
        rows = list(queryset.values(*definition.group_fields).annotate(value=aggregate)[:definition.max_groups + 1])
        if len(rows) > definition.max_groups:
            raise PluginQuotaError("命名查询分组数超过声明上限")
        records = tuple(
            RecordDTO(
                key=RecordKey(str(index)),
                fields={**{field: _safe_value(row[field]) for field in definition.group_fields}, "value": _safe_value(row["value"])},
            )
            for index, row in enumerate(rows, start=1)
        )
        return PageDTO(records=records, total=len(records), page=1, page_size=definition.max_groups)

    def _atomic_update(self, grant: PluginModelGrant, request: object) -> RecordDTO:
        """对单条记录执行清单声明的原子增减或置值更新。"""
        if not isinstance(request, _RecordOperation) or not isinstance(request.payload, AtomicUpdate):
            raise PluginValidationError("原子更新请求无效")
        self._require_operation(grant, "update")
        definition = next((item for item in grant.atomic_updates if item.name == request.payload.name), None)
        if definition is None:
            raise PluginPermissionError("原子更新名称未在清单中声明")
        values = dict(request.payload.values)
        if set(values) != set(definition.input_fields):
            raise PluginPermissionError("原子更新参数未在清单中声明")
        model = self._model(grant)
        field = self._field(model, definition.target_field)
        version_name = grant.concurrency.version_field
        if version_name and request.expected_version is None:
            raise PluginValidationError("该记录更新必须提供 expected_version")
        update_values: dict[str, object] = {}
        if definition.operation in {"increment", "decrement"}:
            amount = values["amount"]
            if isinstance(amount, bool) or not isinstance(amount, (int, float, Decimal)):
                raise PluginValidationError("原子增减 amount 必须为数值")
            if field.get_internal_type() not in {
                "BigIntegerField", "DecimalField", "FloatField", "IntegerField",
                "PositiveBigIntegerField", "PositiveIntegerField",
                "PositiveSmallIntegerField", "SmallIntegerField",
            }:
                raise PluginValidationError("原子增减目标字段不是数值")
            operator = F(definition.target_field) + amount
            if definition.operation == "decrement":
                operator = F(definition.target_field) - amount
            update_values[definition.target_field] = operator
        else:
            try:
                clean_value = field.clean(values["value"], None)
            except (DjangoValidationError, TypeError, ValueError) as exc:
                raise PluginValidationError("原子更新值无效") from exc
            update_values[definition.target_field] = Case(
                When(**{f"{definition.target_field}__isnull": True}, then=Value(clean_value)),
                default=F(definition.target_field), output_field=field,
            )
        if version_name:
            update_values[version_name] = F(version_name) + 1
        for auto_field in model._meta.concrete_fields:
            if isinstance(auto_field, DateField) and auto_field.auto_now:
                update_values[auto_field.name] = auto_field.pre_save(model(), False)
        with transaction.atomic():
            queryset = self._visible_queryset(grant).filter(pk=request.key.id)
            if version_name:
                queryset = queryset.filter(**{version_name: request.expected_version})
            if queryset.update(**update_values) != 1:
                if not self._visible_queryset(grant).filter(pk=request.key.id).exists():
                    raise PluginNotFoundError()
                raise PluginConflictError("记录版本已变化")
            row = self._visible_queryset(grant).filter(pk=request.key.id).first()
            if row is None:
                raise PluginNotFoundError()
        _LOG.info("plugin data write plugin=%s model=%s operation=atomic_update", self._plugin_id, grant.name)
        return self._record(grant, row, select=request.select)


__all__ = ["PluginDataRepository"]
