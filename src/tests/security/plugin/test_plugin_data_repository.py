"""插件数据仓储的授权执行测试（基于内存假模型，不触真实数据库）。

覆盖项目作用域注入、投影字段限制、声明排序的单次 ORM 调用、
不可读过滤字段拒绝，以及正反向关系与关系路径的展开边界。
"""
from __future__ import annotations

from dataclasses import dataclass

import pytest

from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
from src.apps.plugin.core.data_contracts import (
    ConcurrencyGrant,
    ModelScopeGrant,
    PluginModelGrant,
    RelationGrant,
)
from src.apps.plugin.core.data_repository import PluginDataRepository
from src.apps.plugin.core.database import PluginModelRegistry
from src.plugin_sdk.data import (
    DataClient,
    DataFilter,
    DataQuery,
    DataSort,
    RecordKey,
    RelationPath,
    _RecordOperation,
)
from src.plugin_sdk.errors import PluginPermissionError


@dataclass
class _Row:
    """假模型的数据行，字段与授权声明中的字段名对应。"""

    pk: int
    project_id: str
    status: str = "ready"
    secret: str = "hidden"
    record_id: int | None = None
    state: str = "ready"


def _row_value(row: _Row, field_name: str):
    """按字段名读取假数据行的值，未知字段抛 KeyError。"""
    if field_name in {"id", "pk"}:
        return row.pk
    if field_name == "project_id":
        return row.project_id
    if field_name == "status":
        return row.status
    if field_name == "secret":
        return row.secret
    if field_name == "record_id":
        return row.record_id
    if field_name == "state":
        return row.state
    raise KeyError(field_name)


def _assign_row_value(row: _Row, field_name: str, value) -> None:
    """按字段名写入假数据行，未知字段抛 KeyError。"""
    if field_name == "project_id":
        row.project_id = value
        return
    if field_name == "status":
        row.status = value
        return
    if field_name == "secret":
        row.secret = value
        return
    if field_name == "record_id":
        row.record_id = value
        return
    if field_name == "state":
        row.state = value
        return
    raise KeyError(field_name)


class _Field:
    """假模型字段，提供仓储所需的字段协议方法。"""

    def __init__(self, name: str, internal_type: str = "CharField"):
        """记录字段名与内部类型。"""
        self.name = name
        self.internal_type = internal_type

    def get_internal_type(self):
        """返回 Django 内部类型名。"""
        return self.internal_type

    def to_python(self, value):
        """原样返回值。"""
        return value

    def clean(self, value, _instance):
        """原样返回值。"""
        return value

    def value_from_object(self, row):
        """从数据行读取本字段的值。"""
        return _row_value(row, self.name)

    def save_form_data(self, row, value):
        """把值写回数据行。"""
        _assign_row_value(row, self.name, value)


class _Meta:
    """假模型元信息，按字段名提供字段对象。"""

    def __init__(self, fields: tuple[str, ...]):
        """按字段名列表构建字段映射。"""
        self._fields = {name: _Field(name, "IntegerField" if name.endswith("_id") else "CharField") for name in fields}

    def get_field(self, name: str):
        """按名称返回字段对象。"""
        return self._fields[name]


class _QuerySet:
    """内存假查询集，支持过滤、计数、排序与切片。"""

    def __init__(self, rows, order_calls=None):
        """保存行数据并共享排序调用记录列表。"""
        self.rows = list(rows)
        self.order_calls = order_calls if order_calls is not None else []

    def filter(self, *_conditions, **filters):
        """按等值或 __in 条件过滤行。"""
        rows = self.rows
        for name, value in filters.items():
            if name.endswith("__in"):
                field_name = name[:-4]
                rows = [row for row in rows if _row_value(row, field_name) in value]
            else:
                rows = [row for row in rows if _row_value(row, name) == value]
        return _QuerySet(rows, self.order_calls)

    def none(self):
        """返回空查询集。"""
        return _QuerySet((), self.order_calls)

    def count(self):
        """返回行数。"""
        return len(self.rows)

    def first(self):
        """返回首行或 None。"""
        return self.rows[0] if self.rows else None

    def order_by(self, *fields):
        """记录排序调用并按声明字段排序（支持降序前缀）。"""
        self.order_calls.append(fields)
        rows = list(self.rows)
        for field_name in reversed(fields):
            descending = field_name.startswith("-")
            source_name = field_name[1:] if descending else field_name
            rows.sort(key=lambda row: _row_value(row, source_name), reverse=descending)
        return _QuerySet(rows, self.order_calls)

    def __getitem__(self, item):
        """按下标或切片取行。"""
        return self.rows[item]


class _Manager:
    """假模型管理器，共享排序调用记录。"""

    def __init__(self, rows):
        """保存行数据并初始化排序调用记录。"""
        self.rows = rows
        self.order_calls = []

    def all(self):
        """返回全量查询集。"""
        return _QuerySet(self.rows, self.order_calls)


def _model(rows, fields):
    """构造带管理器与元信息的假模型类型。"""
    return type("Model", (), {"_default_manager": _Manager(rows), "_meta": _Meta(fields)})


def _grant(name: str, *, operations, readable, filters=(), ordering=(), relations=()):
    """构造项目作用域下的数据模型授权。"""
    return PluginModelGrant(
        name=name,
        table=name.lower(),
        declared_fields=frozenset({"id", "project_id", "status", "secret", "record_id", "state"}),
        operations=frozenset(operations),
        readable_fields=frozenset(readable),
        writable_fields=frozenset(),
        filters=tuple(filters),
        ordering=frozenset(ordering),
        max_page_size=100,
        scope=ModelScopeGrant(kind="project", project_field="project_id"),
        concurrency=ConcurrencyGrant(),
        relations=tuple(relations),
    )


@pytest.fixture(autouse=True)
def _clear_plugin_models():
    """用例前后清空 sample 插件的模型注册，避免相互污染。"""
    PluginModelRegistry.unregister_plugin("sample")
    yield
    PluginModelRegistry.unregister_plugin("sample")


def _identity(project_ids=("project-a",)):
    """构造绑定指定项目集合的插件调用身份。"""
    return PluginInvocationIdentity(
        caller_plugin_id="sample",
        final_user_id=7,
        project_ids=project_ids,
        invocation_id="request-1",
        source="event",
    )


def test_repository_injects_project_scope_before_returning_records():
    """返回记录前强制注入项目作用域，跨项目行被过滤。"""
    PluginModelRegistry.register(
        "sample", "Record",
        _model((_Row(1, "project-a"), _Row(2, "project-b")), ("project_id", "status", "secret")),
    )
    grant = _grant("Record", operations=("list",), readable=("id", "project_id", "status"))
    repository = PluginDataRepository(plugin_id="sample", identity=_identity(), grants=(grant,))

    page = repository.dispatch("Record", "list", DataQuery(page=1, page_size=20))

    assert [record.key.id for record in page.records] == [1]
    assert page.records[0].fields["project_id"] == "project-a"


def test_repository_projection_is_restricted_to_declared_readable_fields():
    """投影字段限制在已声明可读集合内，越界字段被拒绝。"""
    PluginModelRegistry.register(
        "sample", "Record",
        _model((_Row(1, "project-a"),), ("project_id", "status", "secret")),
    )
    grant = _grant(
        "Record", operations=("list",), readable=("id", "project_id", "status"),
    )
    repository = PluginDataRepository(plugin_id="sample", identity=_identity(), grants=(grant,))

    page = repository.dispatch(
        "Record", "list", DataQuery(select=("status",)),
    )

    assert dict(page.records[0].fields) == {"status": "ready"}
    with pytest.raises(PluginPermissionError, match="投影字段"):
        repository.dispatch("Record", "list", DataQuery(select=("secret",)))


def test_repository_applies_declared_multi_field_ordering_in_one_django_call():
    """声明的多字段排序在一次 ORM 调用内完成。"""
    model = _model(
        (
            _Row(1, "project-a", status="z-last"),
            _Row(2, "project-a", status="a-first"),
            _Row(3, "project-a", status="a-first"),
        ),
        ("id", "project_id", "status", "secret"),
    )
    PluginModelRegistry.register("sample", "Record", model)
    grant = _grant(
        "Record",
        operations=("list",),
        readable=("id", "project_id", "status"),
        ordering=("status", "id"),
    )
    repository = PluginDataRepository(plugin_id="sample", identity=_identity(), grants=(grant,))

    page = repository.dispatch(
        "Record",
        "list",
        DataQuery(ordering=(DataSort("status"), DataSort("id", "desc"))),
    )

    assert model._default_manager.order_calls == [("status", "-id")]
    assert [record.key.id for record in page.records] == [3, 2, 1]


def test_repository_rejects_unreadable_filter_field():
    """即使过滤字段被声明可用，不可读字段仍被拒绝。"""
    PluginModelRegistry.register(
        "sample", "Record", _model((_Row(1, "project-a"),), ("project_id", "status", "secret"))
    )
    grant = _grant(
        "Record", operations=("list",), readable=("id", "project_id", "status"),
        filters=(("secret", frozenset({"eq"})),),
    )
    repository = PluginDataRepository(plugin_id="sample", identity=_identity(), grants=(grant,))

    with pytest.raises(PluginPermissionError):
        repository.dispatch("Record", "list", DataQuery(filters=(DataFilter("secret", "eq", "hidden"),)))


def test_runtime_reverse_relation_only_accepts_frozen_declared_name():
    """反向关系只接受清单冻结声明的关系名。"""
    PluginModelRegistry.register(
        "sample", "Record", _model((_Row(1, "project-a"),), ("project_id", "status", "secret"))
    )
    PluginModelRegistry.register(
        "sample", "Image",
        _model((_Row(2, "project-a", record_id=1, state="complete"),), ("project_id", "record_id", "state")),
    )
    relation = RelationGrant(
        name="images", target="Image", direction="reverse", local_field="id", remote_field="record_id",
        cardinality="many", operations=frozenset({"read"}), filters=(), ordering=(), max_page_size=20,
    )
    record_grant = _grant("Record", operations=("get",), readable=("id", "project_id", "status"), relations=(relation,))
    image_grant = _grant("Image", operations=("list",), readable=("id", "project_id", "record_id", "state"))
    repository = PluginDataRepository(
        plugin_id="sample", identity=_identity(), grants=(record_grant, image_grant),
    )

    page = repository.dispatch("Record", "related", (RecordKey(1), "images", DataQuery(page_size=10)))

    assert [record.fields["record_id"] for record in page.records] == [1]
    with pytest.raises(PluginPermissionError):
        repository.dispatch("Record", "related", (RecordKey(1), "unknown", DataQuery(page_size=10)))


def test_runtime_forward_relation_uses_declared_target_join_only():
    """正向关系只沿声明的目标连接字段遍历。"""
    PluginModelRegistry.register(
        "sample", "Record", _model((_Row(1, "project-a"),), ("project_id", "status", "secret"))
    )
    PluginModelRegistry.register(
        "sample", "Image",
        _model((_Row(2, "project-a", record_id=1, state="complete"),), ("project_id", "record_id", "state")),
    )
    relation = RelationGrant(
        name="record", target="Record", direction="forward", local_field="record_id", remote_field="id",
        cardinality="one", operations=frozenset({"read"}), filters=(), ordering=(), max_page_size=20,
    )
    record_grant = _grant("Record", operations=("get",), readable=("id", "project_id", "status"))
    image_grant = _grant(
        "Image", operations=("get",), readable=("id", "project_id", "record_id", "state"), relations=(relation,),
    )
    repository = PluginDataRepository(
        plugin_id="sample", identity=_identity(), grants=(record_grant, image_grant),
    )

    related = repository.dispatch("Image", "related", (RecordKey(2), "record", DataQuery(page_size=10)))

    assert related.key.id == 1


def test_runtime_expands_declared_reverse_then_forward_relation_path_only():
    """跨模型遍历只能沿 manifest 冻结的关系路径展开。"""
    PluginModelRegistry.register(
        "sample", "Record", _model((_Row(1, "project-a"),), ("project_id", "status", "secret"))
    )
    PluginModelRegistry.register(
        "sample", "Image",
        _model((_Row(2, "project-a", record_id=1, state="complete"),), ("project_id", "record_id", "state")),
    )
    images = RelationGrant(
        name="images", target="Image", direction="reverse", local_field="id", remote_field="record_id",
        cardinality="many", operations=frozenset({"read"}), filters=(), ordering=(), max_page_size=20,
    )
    record = RelationGrant(
        name="record", target="Record", direction="forward", local_field="record_id", remote_field="id",
        cardinality="one", operations=frozenset({"read"}), filters=(), ordering=(), max_page_size=1,
    )
    record_grant = _grant("Record", operations=("get",), readable=("id", "project_id", "status"), relations=(images,))
    image_grant = _grant(
        "Image", operations=("list",), readable=("id", "project_id", "record_id", "state"), relations=(record,),
    )
    repository = PluginDataRepository(
        plugin_id="sample", identity=_identity(), grants=(record_grant, image_grant),
    )

    expanded = repository.dispatch(
        "Record", "get", _RecordOperation(key=RecordKey(1), include=(RelationPath(("images", "record")),)),
    )

    image = expanded.relations["images"].records[0]
    assert image.key == RecordKey(2)
    assert image.relations["record"].key == RecordKey(1)
    with pytest.raises(PluginPermissionError):
        repository.dispatch(
            "Record", "get", _RecordOperation(key=RecordKey(1), include=(RelationPath(("images", "unknown")),)),
        )


def test_repository_applies_declared_include_relation_ordering_in_one_django_call():
    """关系排序在 include 展开后仍在一次 ORM 调用内完成。"""
    record_model = _model(
        (_Row(1, "project-a"),),
        ("id", "project_id", "status", "secret"),
    )
    image_model = _model(
        (
            _Row(2, "project-a", record_id=1, state="z-last"),
            _Row(3, "project-a", record_id=1, state="a-first"),
            _Row(4, "project-a", record_id=1, state="a-first"),
        ),
        ("id", "project_id", "record_id", "state"),
    )
    PluginModelRegistry.register("sample", "Record", record_model)
    PluginModelRegistry.register("sample", "Image", image_model)
    images = RelationGrant(
        name="images",
        target="Image",
        direction="reverse",
        local_field="id",
        remote_field="record_id",
        cardinality="many",
        operations=frozenset({"read"}),
        filters=(),
        ordering=("state", "id"),
        max_page_size=20,
    )
    record_grant = _grant(
        "Record",
        operations=("get",),
        readable=("id", "project_id", "status"),
        relations=(images,),
    )
    image_grant = _grant(
        "Image",
        operations=("list",),
        readable=("id", "project_id", "record_id", "state"),
        ordering=("state", "id"),
    )
    repository = PluginDataRepository(
        plugin_id="sample",
        identity=_identity(),
        grants=(record_grant, image_grant),
    )

    expanded = repository.dispatch(
        "Record",
        "get",
        _RecordOperation(key=RecordKey(1), include=(RelationPath("images"),)),
    )

    assert image_model._default_manager.order_calls == [("state", "id")]
    assert [record.key.id for record in expanded.relations["images"].records] == [3, 4, 2]


def test_public_sdk_allows_runtime_selected_declared_relation_only():
    """公开 SDK 只能访问运行时选中的已声明关系。"""
    PluginModelRegistry.register(
        "sample", "Record", _model((_Row(1, "project-a"),), ("project_id", "status", "secret"))
    )
    PluginModelRegistry.register(
        "sample", "Image",
        _model((_Row(2, "project-a", record_id=1, state="complete"),), ("project_id", "record_id", "state")),
    )
    images = RelationGrant(
        name="images", target="Image", direction="reverse", local_field="id", remote_field="record_id",
        cardinality="many", operations=frozenset({"read"}), filters=(), ordering=(), max_page_size=20,
    )
    record_grant = _grant("Record", operations=("get",), readable=("id", "project_id", "status"), relations=(images,))
    image_grant = _grant("Image", operations=("list",), readable=("id", "project_id", "record_id", "state"))
    repository = PluginDataRepository(
        plugin_id="sample", identity=_identity(), grants=(record_grant, image_grant),
    )

    class Gateway:
        """把 SDK 数据调用转发到被测仓储的假网关。"""

        def call_data(self, repository_name, operation, request):
            """转发一次数据操作。"""
            return repository.dispatch(repository_name, operation, request)

    records = DataClient(Gateway()).repository("Record")
    selected_relation = "images"
    expanded = records.get(key=RecordKey(1), include=(RelationPath(selected_relation),))
    related = records.related(key=RecordKey(1), relation=selected_relation, query=DataQuery(page_size=10))

    assert expanded.relations[selected_relation].records[0].key == RecordKey(2)
    assert related.records[0].key == RecordKey(2)
    with pytest.raises(PluginPermissionError):
        records.related(key=RecordKey(1), relation="not_declared", query=DataQuery(page_size=10))
