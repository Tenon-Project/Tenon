"""插件命名空间数据的不可变请求、响应与受限仓储客户端。"""

from __future__ import annotations

from collections import namedtuple
from types import MappingProxyType
from typing import Any, Mapping, Protocol


def _frozen_mapping(values: Mapping[str, Any]) -> Mapping[str, Any]:
    """把字段值收敛为只读映射；非映射时抛出 ``TypeError``。"""
    if not isinstance(values, Mapping):
        raise TypeError("字段值必须为映射")
    return MappingProxyType({str(key): value for key, value in values.items()})


def _identifier(value: str, *, field: str) -> str:
    """校验并归一化声明式标识符；非法时抛出 ``ValueError``。"""
    normalised = str(value or "").strip()
    if not normalised or "__" in normalised or not normalised.replace("_", "a").isalnum():
        raise ValueError(f"{field} 必须是声明的标识符")
    return normalised


class _DataGateway(Protocol):
    """仅由 SDK 私有客户端调用的宿主数据网关。"""

    def call_data(self, repository: str, operation: str, request: object) -> object:
        """调用已声明的插件数据操作。"""


class _ValidatedTuple:
    """让 namedtuple 的辅助构造路径也回到每个 DTO 的公开校验入口。"""

    __slots__ = ()

    @classmethod
    def _make(cls, iterable):
        """绕过 namedtuple 默认构造，回到公开校验入口。"""
        return cls(*tuple(iterable))

    def __eq__(self, other):
        """仅当类型相同且字段值相等时判定相等。"""
        return type(self) is type(other) and tuple.__eq__(self, other)

    def __ne__(self, other):
        """``__eq__`` 的反向判定。"""
        return not self == other

    def _replace(self, /, **changes):
        """按已声明字段替换值并重新走公开构造校验。"""
        unknown = set(changes).difference(self._fields)
        if unknown:
            names = ", ".join(sorted(unknown))
            raise ValueError(f"未声明字段: {names}")
        values = dict(zip(self._fields, tuple(self)))
        values.update(changes)
        return type(self)(**values)


_DataFilterBase = namedtuple("_DataFilterBase", ("field", "operator", "value"), defaults=(None,))


class DataFilter(_ValidatedTuple, _DataFilterBase):
    """不可变的声明式字段筛选条件。"""

    __slots__ = ()

    def __new__(cls, field: str, operator: str, value: Any = None):
        """构造筛选条件；字段名与操作符必须通过声明校验。"""
        normalized_field = _identifier(field, field="field")
        normalized_operator = str(operator or "").strip()
        if normalized_operator not in {
            "eq", "ne", "in", "lt", "lte", "gt", "gte", "contains", "startswith", "is_null"
        }:
            raise ValueError("operator 不受支持")
        return super().__new__(cls, normalized_field, normalized_operator, value)


_DataPredicateBase = namedtuple("_DataPredicateBase", ("operator", "children"), defaults=((),))


class DataPredicate(_ValidatedTuple, _DataPredicateBase):
    """不可变的布尔筛选树。"""

    __slots__ = ()

    def __new__(cls, operator: str, children: tuple[DataFilter | "DataPredicate", ...] = ()):
        """构造布尔谓词；校验操作符与子条件数量约束。"""
        normalized_operator = str(operator or "").strip()
        if normalized_operator not in {"and", "or", "not"}:
            raise ValueError("predicate operator 不受支持")
        normalized_children = tuple(children)
        if normalized_operator == "not" and len(normalized_children) != 1:
            raise ValueError("not 谓词必须包含一个条件")
        if normalized_operator == "or" and not normalized_children:
            raise ValueError("or 谓词不能为空")
        if any(not isinstance(child, (DataFilter, DataPredicate)) for child in normalized_children):
            raise TypeError("谓词条件必须是 DataFilter 或 DataPredicate")
        return super().__new__(cls, normalized_operator, normalized_children)

    @classmethod
    def all_of(cls, *children: DataFilter | "DataPredicate") -> "DataPredicate":
        """构造 and 谓词，全部子条件成立才匹配。"""
        return cls("and", tuple(children))

    @classmethod
    def any_of(cls, *children: DataFilter | "DataPredicate") -> "DataPredicate":
        """构造 or 谓词，任一子条件成立即匹配。"""
        return cls("or", tuple(children))

    @classmethod
    def negate(cls, child: DataFilter | "DataPredicate") -> "DataPredicate":
        """构造 not 谓词，取反唯一子条件。"""
        return cls("not", (child,))


_DataSortBase = namedtuple("_DataSortBase", ("field", "direction"), defaults=("asc",))


class DataSort(_ValidatedTuple, _DataSortBase):
    """不可变的声明式排序。"""

    __slots__ = ()

    def __new__(cls, field: str, direction: str = "asc"):
        """构造排序项；方向仅限 asc / desc。"""
        normalized_field = _identifier(field, field="field")
        normalized_direction = str(direction or "").lower()
        if normalized_direction not in {"asc", "desc"}:
            raise ValueError("排序方向只能为 asc 或 desc")
        return super().__new__(cls, normalized_field, normalized_direction)


_RelationPathBase = namedtuple("_RelationPathBase", ("segments",))


class RelationPath(_ValidatedTuple, _RelationPathBase):
    """由 manifest 冻结关系名称组成的不可变路径。"""

    __slots__ = ()

    def __new__(cls, value: str | tuple[str, ...]):
        """构造关系路径；深度限制为 1 到 2 段。"""
        segments = tuple(value.split(".")) if isinstance(value, str) else tuple(value)
        if not 1 <= len(segments) <= 2:
            raise ValueError("关系路径深度必须在 1 到 2 之间")
        return super().__new__(cls, tuple(_identifier(item, field="relation") for item in segments))


_DataQueryBase = namedtuple(
    "_DataQueryBase",
    ("filters", "predicate", "ordering", "page", "page_size", "include", "select"),
    defaults=((), None, (), 1, 100, (), ()),
)


class DataQuery(_ValidatedTuple, _DataQueryBase):
    """不可变的受限数据查询。"""

    __slots__ = ()

    def __new__(
        cls,
        filters: tuple[DataFilter, ...] = (),
        predicate: DataPredicate | None = None,
        ordering: tuple[DataSort, ...] = (),
        page: int = 1,
        page_size: int = 100,
        include: tuple[RelationPath, ...] = (),
        select: tuple[str, ...] = (),
    ):
        """构造受限查询；逐项校验类型、重复字段与分页范围。"""
        normalized_filters = tuple(filters)
        normalized_ordering = tuple(ordering)
        normalized_include = tuple(include)
        normalized_select = tuple(_identifier(item, field="select") for item in select)
        if any(not isinstance(item, DataFilter) for item in normalized_filters):
            raise TypeError("filters 必须由 DataFilter 组成")
        if predicate is not None and not isinstance(predicate, DataPredicate):
            raise TypeError("predicate 必须是 DataPredicate")
        if any(not isinstance(item, DataSort) for item in normalized_ordering):
            raise TypeError("ordering 必须由 DataSort 组成")
        if any(not isinstance(item, RelationPath) for item in normalized_include):
            raise TypeError("include 必须由 RelationPath 组成")
        if len(normalized_select) != len(set(normalized_select)):
            raise ValueError("select 不得包含重复字段")
        normalized_page, normalized_page_size = int(page), int(page_size)
        if normalized_page < 1 or not 1 <= normalized_page_size <= 500:
            raise ValueError("分页范围无效")
        return super().__new__(
            cls,
            normalized_filters,
            predicate,
            normalized_ordering,
            normalized_page,
            normalized_page_size,
            normalized_include,
            normalized_select,
        )


_RelationFilterBase = namedtuple('_RelationFilterBase', ('relation', 'filters'))


class RelationFilter(_ValidatedTuple, _RelationFilterBase):
    """不可变的关系筛选条件，绑定关系名与筛选子句。"""

    __slots__ = ()

    def __new__(cls, relation: str, filters: tuple[DataFilter, ...]):
        """构造关系筛选；子句数量限制为 1 到 8 条。"""
        normalized = tuple(filters)
        if not 1 <= len(normalized) <= 8 or any(not isinstance(item, DataFilter) for item in normalized):
            raise ValueError('关系筛选必须包含 1 到 8 个 DataFilter')
        return super().__new__(cls, _identifier(relation, field='relation'), normalized)


_NamedQueryRequestBase = namedtuple("_NamedQueryRequestBase", ("name", "filters", "parameters", "related_filters"), defaults=(None, {}, ()))


class NamedQueryRequest(_ValidatedTuple, _NamedQueryRequestBase):
    """不可变的已声明命名查询请求。"""

    __slots__ = ()

    def __new__(cls, name: str, filters: DataPredicate | None = None, parameters: Mapping[str, Any] = {},
        related_filters: tuple[RelationFilter, ...] = ()):
        """构造命名查询请求；校验谓词、参数与关系筛选约束。"""
        normalized_name = _identifier(name, field="name")
        if filters is not None and not isinstance(filters, DataPredicate):
            raise TypeError("filters 必须是 DataPredicate")
        related = tuple(related_filters)
        if len(related) > 4 or any(not isinstance(item, RelationFilter) for item in related):
            raise ValueError('关系筛选数量或类型无效')
        return super().__new__(cls, normalized_name, filters, _frozen_mapping(parameters), related)


_ScalarResultDTOBase = namedtuple("_ScalarResultDTOBase", ("name", "value"))


class ScalarResultDTO(_ValidatedTuple, _ScalarResultDTOBase):
    """不可变的标量查询响应。"""

    __slots__ = ()


_RecordKeyBase = namedtuple("_RecordKeyBase", ("id",))


class RecordKey(_ValidatedTuple, _RecordKeyBase):
    """不可变记录主键。"""

    __slots__ = ()

    def __new__(cls, id: str | int):
        """构造记录主键；拒绝布尔值与空字符串。"""
        if isinstance(id, bool) or not isinstance(id, (str, int)) or str(id).strip() == "":
            raise ValueError("记录主键无效")
        return super().__new__(cls, id)


_CreateRecordBase = namedtuple("_CreateRecordBase", ("values",))



class CreateRecord(_ValidatedTuple, _CreateRecordBase):
    """不可变创建记录请求。"""

    __slots__ = ()

    def __new__(cls, values: Mapping[str, Any]):
        """冻结字段值映射后构造创建请求。"""
        return super().__new__(cls, _frozen_mapping(values))


_UpdateRecordBase = namedtuple("_UpdateRecordBase", ("changes",))


class UpdateRecord(_ValidatedTuple, _UpdateRecordBase):
    """不可变更新记录请求。"""

    __slots__ = ()

    def __new__(cls, changes: Mapping[str, Any]):
        """冻结变更映射后构造更新请求。"""
        return super().__new__(cls, _frozen_mapping(changes))


_AtomicUpdateBase = namedtuple("_AtomicUpdateBase", ("name", "values"))


class AtomicUpdate(_ValidatedTuple, _AtomicUpdateBase):
    """不可变原子更新请求。"""

    __slots__ = ()

    def __new__(cls, name: str, values: Mapping[str, Any]):
        """构造命名原子更新请求；名称须为声明标识符。"""
        return super().__new__(cls, _identifier(name, field="name"), _frozen_mapping(values))


_RecordDTOBase = namedtuple(
    "_RecordDTOBase",
    ("key", "fields", "version", "relations", "created"),
    defaults=(None, {}, False),
)


class RecordDTO(_ValidatedTuple, _RecordDTOBase):
    """不可变的插件数据记录快照。"""

    __slots__ = ()

    def __new__(
        cls,
        key: RecordKey,
        fields: Mapping[str, Any],
        version: int | None = None,
        relations: Mapping[str, "PageDTO | RecordDTO | None"] = {},
        created: bool = False,
    ):
        """构造记录快照；key 必须是 RecordKey。"""
        if not isinstance(key, RecordKey):
            raise TypeError("key 必须是 RecordKey")
        return super().__new__(
            cls,
            key,
            _frozen_mapping(fields),
            version,
            _frozen_mapping(relations),
            bool(created),
        )


_PageDTOBase = namedtuple("_PageDTOBase", ("records", "total", "page", "page_size"))


class PageDTO(_ValidatedTuple, _PageDTOBase):
    """不可变的分页记录快照。"""

    __slots__ = ()

    def __new__(cls, records: tuple[RecordDTO, ...], total: int, page: int, page_size: int):
        """构造分页快照；校验记录类型与分页范围。"""
        normalized_records = tuple(records)
        if any(not isinstance(item, RecordDTO) for item in normalized_records):
            raise TypeError("records 必须由 RecordDTO 组成")
        normalized_total, normalized_page, normalized_page_size = int(total), int(page), int(page_size)
        if normalized_total < 0 or normalized_page < 1 or not 1 <= normalized_page_size <= 500:
            raise ValueError("分页响应范围无效")
        return super().__new__(cls, normalized_records, normalized_total, normalized_page, normalized_page_size)


_RecordOperationBase = namedtuple(
    "_RecordOperationBase",
    ("key", "payload", "expected_version", "idempotency_key", "include", "select"),
    defaults=(None, None, "", (), ()),
)


class _RecordOperation(_ValidatedTuple, _RecordOperationBase):
    """宿主内部不可变仓储操作封装。"""

    __slots__ = ()

    def __new__(
        cls,
        key: RecordKey,
        payload: object | None = None,
        expected_version: int | None = None,
        idempotency_key: str = "",
        include: tuple[RelationPath, ...] = (),
        select: tuple[str, ...] = (),
    ):
        """构造仓储操作封装；校验 select 字段不重复。"""
        normalized_select = tuple(_identifier(item, field="select") for item in select)
        if len(normalized_select) != len(set(normalized_select)):
            raise ValueError("select 不得包含重复字段")
        return super().__new__(
            cls, key, payload, expected_version, str(idempotency_key),
            tuple(include), normalized_select,
        )


class RepositoryClient:
    """一个插件自身已声明模型的受限仓储；不返回 ORM 对象。"""

    __slots__ = ("__gateway", "__name")

    def __init__(self, gateway: _DataGateway, name: str):
        """绑定宿主数据网关与已声明的仓储名称。"""
        self.__gateway = gateway
        self.__name = _identifier(name, field="repository")

    def _dispatch(self, operation: str, request: object) -> object:
        """把操作与请求转发给宿主数据网关。"""
        return self.__gateway.call_data(self.__name, operation, request)

    def get(self, *, key: RecordKey, include: tuple[RelationPath, ...] = (), select: tuple[str, ...] = ()) -> RecordDTO | None:
        """按主键读取单条记录；不存在时返回 ``None``。"""
        return self._dispatch("get", _RecordOperation(key=key, include=tuple(include), select=select))

    def get_for_update(self, *, key: RecordKey, select: tuple[str, ...] = ()) -> RecordDTO | None:
        return self._dispatch("get_for_update", _RecordOperation(key=key, select=select))

    def list(self, query: DataQuery) -> PageDTO:
        """按受限查询分页读取记录。"""
        if not isinstance(query, DataQuery):
            raise TypeError("query 必须是 DataQuery")
        return self._dispatch("list", query)

    def path_page(self, query, *, field, size_field, prefix, recursive, summary, search="", extensions=False, mime_field=""):
        """Page file-like paths and optionally aggregate version-wide formats."""
        request = (query, field, size_field, prefix, recursive, summary, search, extensions)
        return self._dispatch("path_page", (*request, mime_field) if mime_field else request)

    def create_many(self, entries):
        """Atomically create up to 200 (idempotency_key, CreateRecord) entries.

        Requires both create and create_many grants and the same scope; exact replays count
        as successful, while any conflicting entry rolls back the batch.
        """
        return self._dispatch("create_many", tuple(entries))

    def count(self, query: DataQuery) -> int:
        """统计满足查询条件的记录数。"""
        if not isinstance(query, DataQuery):
            raise TypeError("query 必须是 DataQuery")
        return self._dispatch("count", query)

    def create(
        self,
        record: CreateRecord,
        *,
        idempotency_key: str,
        key: RecordKey | None = None,
        select: tuple[str, ...] = (),
    ) -> RecordDTO:
        """创建记录；必须提供幂等键以防重复提交。"""
        if not isinstance(record, CreateRecord):
            raise TypeError("record 必须是 CreateRecord")
        if key is not None and not isinstance(key, RecordKey):
            raise TypeError("create key 必须是 RecordKey")
        return self._dispatch(
            "create",
            _RecordOperation(
                key=key or RecordKey("new"),
                payload=record,
                idempotency_key=str(idempotency_key),
                select=select,
            ),
        )

    def update(self, key: RecordKey, record: UpdateRecord, *, expected_version: int | None = None, select: tuple[str, ...] = ()) -> RecordDTO:
        """按主键更新记录；可带期望版本做乐观并发控制。"""
        if not isinstance(key, RecordKey) or not isinstance(record, UpdateRecord):
            raise TypeError("更新请求无效")
        return self._dispatch("update", _RecordOperation(key=key, payload=record, expected_version=expected_version, select=select))

    def delete_many(self, keys: tuple[RecordKey, ...]) -> None:
        """按主键原子删除最多 500 条无版本记录，需具备删除权限。"""
        self._dispatch("delete_many", keys)

    def delete(self, key: RecordKey, *, expected_version: int | None = None) -> None:
        """按主键删除记录；可带期望版本做乐观并发控制。"""
        if not isinstance(key, RecordKey):
            raise TypeError("key 必须是 RecordKey")
        self._dispatch("delete", _RecordOperation(key=key, expected_version=expected_version))

    def upsert(self, record: CreateRecord, *, idempotency_key: str, select: tuple[str, ...] = ()) -> RecordDTO:
        """存在则更新、不存在则创建；必须提供幂等键。"""
        if not isinstance(record, CreateRecord):
            raise TypeError("record 必须是 CreateRecord")
        return self._dispatch("upsert", _RecordOperation(key=RecordKey("upsert"), payload=record, idempotency_key=str(idempotency_key), select=select))

    def has_restricted_named_query(self, name: str) -> bool:
        """仅检查本插件生效的精确受限命名查询授权。"""
        return self._dispatch("has_restricted_named_query", _identifier(name, field="query")) is True

    def query_named(self, request: NamedQueryRequest) -> ScalarResultDTO | PageDTO:
        """执行已声明的命名查询；返回标量或分页结果。"""
        if not isinstance(request, NamedQueryRequest):
            raise TypeError("request 必须是 NamedQueryRequest")
        return self._dispatch("query_named", request)

    def query_grouped(self, requests: tuple[NamedQueryRequest, ...]) -> PageDTO:
        if type(requests) is not tuple or not 1 <= len(requests) <= 16 or any(
            type(item) is not NamedQueryRequest for item in requests
        ):
            raise ValueError("分组统计需要 1 至 16 项命名查询")
        return self._dispatch("query_grouped", requests)

    def atomic_update(self, key: RecordKey, request: AtomicUpdate, *, expected_version: int | None = None, select: tuple[str, ...] = ()) -> RecordDTO:
        """对记录执行命名原子更新（如计数器增减）。"""
        if not isinstance(key, RecordKey) or not isinstance(request, AtomicUpdate):
            raise TypeError("原子更新请求无效")
        return self._dispatch("atomic_update", _RecordOperation(key=key, payload=request, expected_version=expected_version, select=select))

    def related(self, key: RecordKey, *, relation: str, query: DataQuery) -> PageDTO | RecordDTO | None:
        """读取记录的关系数据；按关系基数返回分页或单条。"""
        if not isinstance(key, RecordKey) or not isinstance(query, DataQuery):
            raise TypeError("关系查询请求无效")
        return self._dispatch("related", (key, _identifier(relation, field="relation"), query))


class DataTransaction:
    """数据事务上下文；外部副作用拦截由宿主运行时执行。"""

    __slots__ = ("__gateway", "__active")

    def __init__(self, gateway: _DataGateway):
        """绑定宿主数据网关；事务尚未激活。"""
        self.__gateway = gateway
        self.__active = False

    def __enter__(self) -> "DataTransaction":
        """开启宿主数据事务并返回事务上下文本身。"""
        self.__gateway.call_data("_transaction", "begin", None)
        self.__active = True
        return self

    def __exit__(self, exc_type, exc_value, traceback) -> bool:
        """退出事务：有异常则回滚，否则提交。"""
        self.__gateway.call_data("_transaction", "rollback" if exc_type else "commit", None)
        self.__active = False
        return False

    def repository(self, name: str) -> RepositoryClient:
        """在事务内获取指定仓储客户端；事务未开始时抛错。"""
        if not self.__active:
            raise RuntimeError("数据事务尚未开始")
        return RepositoryClient(self.__gateway, name)


class DataClient:
    """插件命名空间数据入口；模型名仅能在宿主的已声明列表中解析。"""

    __slots__ = ("__gateway",)

    def __init__(self, gateway: _DataGateway):
        """绑定宿主数据网关。"""
        self.__gateway = gateway

    def repository(self, name: str) -> RepositoryClient:
        """获取指定已声明模型的受限仓储客户端。"""
        return RepositoryClient(self.__gateway, name)

    def transaction(self) -> DataTransaction:
        """创建数据事务上下文（未开启）。"""
        return DataTransaction(self.__gateway)


__all__ = [
    "AtomicUpdate",
    "CreateRecord",
    "DataClient",
    "DataFilter",
    "DataPredicate",
    "DataQuery",
    "DataSort",
    "DataTransaction",
    "NamedQueryRequest",
    "PageDTO",
    "RecordDTO",
    "RecordKey",
    "RelationPath",
    "RelationFilter",
    "RepositoryClient",
    "ScalarResultDTO",
    "UpdateRecord",
]
