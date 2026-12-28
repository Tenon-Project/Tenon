"""FakeHost v3 测试替身的行为契约测试。

覆盖投影、幂等、乐观锁、命名查询、关联过滤、TTL 冻结与消息幂等快照。
"""
import pytest

from src.plugin_sdk.cache_namespace import CacheKey
from src.plugin_sdk.data import (
    AtomicUpdate,
    CreateRecord,
    DataFilter,
    DataPredicate,
    DataQuery,
    DataSort,
    NamedQueryRequest,
    PageDTO,
    RelationPath,
    RelationFilter,
    UpdateRecord,
)
from src.plugin_sdk.errors import (
    PluginConflictError,
    PluginPermissionError,
    PluginQuotaError,
    PluginValidationError,
)
from src.plugin_sdk.testing import FakeHost


def test_fake_host_enforces_projection_for_reads_and_write_results():
    """读写结果按 select 投影裁剪，越界投影字段被拒绝。"""
    host = FakeHost(plugin_id="sample").declare_model(
        "Item",
        fields={
            "id": "uuid", "name": "str", "status": "str", "counter": "int",
            "version": "int", "idempotency_key": "str",
        },
        operations=("get", "list", "create", "update"),
        readable_fields=("name", "status", "counter"),
        writable_fields=("name", "status", "counter"),
        version_field="version",
        idempotency_field="idempotency_key",
        atomic_updates=({
            "name": "increment_counter", "target_field": "counter",
            "operation": "increment", "input_fields": ("amount",),
        },),
    )
    repository = host.context().data.repository("Item")

    created = repository.create(
        CreateRecord({"name": "first", "status": "queued", "counter": 0}),
        idempotency_key="item-1",
        select=("name",),
    )
    listed = repository.list(DataQuery(select=("status",)))
    fetched = repository.get(key=created.key, select=("counter",))
    updated = repository.update(
        created.key,
        UpdateRecord({"status": "running"}),
        expected_version=created.version,
        select=("status",),
    )
    incremented = repository.atomic_update(
        created.key,
        AtomicUpdate("increment_counter", {"amount": 2}),
        expected_version=updated.version,
        select=("counter",),
    )

    assert dict(created.fields) == {"name": "first"}
    assert dict(listed.records[0].fields) == {"status": "queued"}
    assert dict(fetched.fields) == {"counter": 0}
    assert dict(updated.fields) == {"status": "running"}
    assert dict(incremented.fields) == {"counter": 2}
    assert incremented.version == 3
    with pytest.raises(PluginPermissionError, match="投影字段"):
        repository.list(DataQuery(select=("version",)))


def test_fake_host_exercises_declared_repository_and_namespace_without_django():
    """FakeHost 在不依赖 Django 的情况下运行仓储与缓存命名空间。"""
    host = FakeHost(plugin_id="sample")
    host.declare_model(
        "Item",
        fields={"id": "int", "status": "str"},
        operations=("get", "list", "create", "update"),
        readable_fields=("id", "status"),
        writable_fields=("status",),
    )
    host.declare_cache_namespace(
        "state",
        operations=("get", "set"),
        key_fields=(("item_id", "int"),),
        default_ttl_seconds=60,
        max_ttl_seconds=300,
        max_value_bytes=1024,
        recovery="rebuild_from_items",
    )
    context = host.context()

    created = context.data.repository("Item").create(
        CreateRecord(values={"status": "queued"}), idempotency_key="item-1",
    )
    context.cache.namespace("state").set(
        key=CacheKey({"item_id": created.key.id}), value="ready", ttl_seconds=60,
    )

    assert context.cache.namespace("state").get(key=CacheKey({"item_id": created.key.id})) == "ready"


def test_fake_host_enforces_declared_scope_predicates_relations_and_ttl():
    """FakeHost 执行声明的 scope、谓词、关联与 TTL 过期语义。"""
    host = FakeHost(plugin_id="sample").with_user(7)
    host.declare_model(
        "Record",
        fields={"id": "int", "user_id": "int", "status": "str"},
        operations=("get", "list", "create"),
        readable_fields=("id", "user_id", "status"),
        writable_fields=("status",),
        filters={"status": ("eq", "ne")},
        ordering=("status",),
        scope="user",
    ).declare_model(
        "Image",
        fields={"id": "int", "user_id": "int", "record_id": "int", "state": "str"},
        operations=("get", "list", "create"),
        readable_fields=("id", "user_id", "record_id", "state"),
        writable_fields=("record_id", "state"),
        filters={"state": ("eq",)},
        scope="user",
    ).declare_relation(
        "Record", name="images", target="Image", direction="reverse", local_field="id",
        remote_field="record_id", cardinality="many", max_page_size=10,
    ).declare_cache_namespace(
        "state",
        operations=("get", "set"),
        key_fields=(("item_id", "int"),),
        default_ttl_seconds=60,
        max_ttl_seconds=300,
        max_value_bytes=1024,
        recovery="rebuild_from_items",
    )
    context = host.context()
    records = context.data.repository("Record")
    images = context.data.repository("Image")
    ready = records.create(CreateRecord({"status": "ready"}), idempotency_key="record-ready")
    records.create(CreateRecord({"status": "queued"}), idempotency_key="record-queued")
    images.create(CreateRecord({"record_id": ready.key.id, "state": "ready"}), idempotency_key="image-1")

    page = records.list(DataQuery(
        predicate=DataPredicate.any_of(DataFilter("status", "eq", "ready")),
        ordering=(DataSort("status", "asc"),),
        include=(RelationPath("images"),),
    ))
    related = records.related(
        ready.key,
        relation="images",
        query=DataQuery(filters=(DataFilter("state", "eq", "ready"),), page_size=10),
    )

    assert [record.fields["status"] for record in page.records] == ["ready"]
    assert page.records[0].relations["images"].total == 1
    assert related.total == 1

    namespace = context.cache.namespace("state")
    namespace.set(key=CacheKey({"item_id": ready.key.id}), value="ready", ttl_seconds=60)
    host.freeze_time(host.gateway.fixed_time + 60)
    assert namespace.get(key=CacheKey({"item_id": ready.key.id}), default=None) is None

    with pytest.raises(PluginConflictError):
        with context.data.transaction():
            namespace.set(key=CacheKey({"item_id": ready.key.id}), value="blocked", ttl_seconds=60)


def test_fake_host_cache_add_reclaims_expired_namespace_key():
    """过期键可被 add 重新抢占（锁语义）。"""
    host = FakeHost(plugin_id="sample").declare_cache_namespace(
        "locks",
        operations=("add",),
        key_fields=(("job_id", "str"),),
        default_ttl_seconds=60,
        max_ttl_seconds=300,
        max_value_bytes=64,
        recovery="reacquire_after_expiry",
    )
    namespace = host.context().cache.namespace("locks")
    key = CacheKey({"job_id": "job-a"})

    assert namespace.add(key=key, value=1, ttl_seconds=1) is True
    host.freeze_time(host.gateway.fixed_time + 1)
    assert namespace.add(key=key, value=1, ttl_seconds=1) is True


def test_fake_host_delete_keeps_idempotency_indexes_and_integer_keys_monotonic():
    """删除记录后幂等索引仍生效，整型主键保持单调递增。"""
    host = FakeHost(plugin_id="sample")
    host.declare_model(
        "Item",
        fields={"status": "str", "version": "int", "idempotency_key": "str"},
        operations=("get", "list", "create", "delete"),
        readable_fields=("status", "version", "idempotency_key"),
        writable_fields=("status",),
        filters={"status": ("eq",)},
        ordering=("id",),
        scope="plugin",
        idempotency_field="idempotency_key",
    )
    repository = host.context().data.repository("Item")

    first = repository.create(CreateRecord({"status": "first"}), idempotency_key="first")
    second = repository.create(CreateRecord({"status": "second"}), idempotency_key="second")
    repository.delete(first.key, expected_version=first.version)
    replayed_second = repository.create(CreateRecord({"status": "second"}), idempotency_key="second")
    third = repository.create(CreateRecord({"status": "third"}), idempotency_key="third")

    assert replayed_second.key == second.key
    assert replayed_second.created is False
    assert third.key.id > second.key.id
    assert tuple(record.key.id for record in repository.list(DataQuery(ordering=(DataSort("id"),))).records) == (
        second.key.id,
        third.key.id,
    )


def test_fake_host_keeps_business_version_separate_from_optimistic_version():
    """业务 version 字段与乐观锁版本相互独立。"""
    host = FakeHost(plugin_id="sample").declare_model(
        "EnvPresetVersion",
        fields={"id": "int", "version": "int", "kind": "str"},
        operations=("get", "list", "create"),
        readable_fields=("version", "kind"),
        writable_fields=("version", "kind"),
        filters={"id": ("eq",)},
        ordering=("version",),
        version_field="",
    )

    record = host.context().data.repository("EnvPresetVersion").create(
        CreateRecord({"version": 7, "kind": "docker"}),
        idempotency_key="env-v7",
    )

    assert record.fields["version"] == 7
    assert record.version is None


def test_fake_host_applies_declared_defaults_and_auto_timestamps():
    """声明的默认值与自动时间戳在创建和更新时正确生效。"""
    host = FakeHost(plugin_id="sample").declare_model(
        "DeliveryClaim",
        fields={
            "id": "uuid",
            "state": "str",
            "idempotency_key": "str",
            "version": "int",
            "claimed_at": "datetime",
            "updated_at": "datetime",
        },
        operations=("get", "create", "update"),
        readable_fields=(
            "state",
            "idempotency_key",
            "version",
            "claimed_at",
            "updated_at",
        ),
        writable_fields=("state",),
        version_field="version",
        idempotency_field="idempotency_key",
        defaults={"state": "pending"},
        auto_now_add_fields=("claimed_at",),
        auto_now_fields=("updated_at",),
    )
    repository = host.context().data.repository("DeliveryClaim")

    created = repository.create(CreateRecord({}), idempotency_key="delivery-1")
    claimed_at = created.fields["claimed_at"]
    first_updated_at = created.fields["updated_at"]
    host.freeze_time(host.gateway.fixed_time + 5)
    updated = repository.update(
        created.key,
        UpdateRecord({"state": "delivered"}),
        expected_version=created.version,
    )
    replayed = repository.create(CreateRecord({}), idempotency_key="delivery-1")

    assert created.fields["state"] == "pending"
    assert updated.fields["state"] == "delivered"
    assert updated.fields["claimed_at"] == claimed_at
    assert updated.fields["updated_at"] > first_updated_at
    assert replayed.key == created.key
    assert replayed.fields["state"] == "delivered"
    assert replayed.created is False


def test_fake_host_message_idempotency_owns_a_deep_request_snapshot():
    """消息幂等持有深拷贝请求快照，外部修改不影响已投递内容。"""
    host = FakeHost(plugin_id="sample")
    context = host.context()
    payload = {
        "user_ids": [7],
        "title": "delivery",
        "content": "immutable fact",
        "level": "info",
        "metadata": {"labels": ["one"]},
        "idempotency_key": "delivery-1",
    }

    first = context.messages.send(payload)
    payload["user_ids"].append(8)
    payload["metadata"]["labels"].append("two")
    replayed = context.messages.send({
        "user_ids": [7],
        "title": "delivery",
        "content": "immutable fact",
        "level": "info",
        "metadata": {"labels": ["one"]},
        "idempotency_key": "delivery-1",
    })

    assert first == {"delivered_count": 1, "skipped_count": 0, "replayed": False}
    assert replayed == {"delivered_count": 1, "skipped_count": 0, "replayed": True}
    assert host.gateway.messages == [{
        "user_ids": [7],
        "title": "delivery",
        "content": "immutable fact",
        "level": "info",
        "metadata": {"labels": ["one"]},
        "idempotency_key": "delivery-1",
        "created_at": host.gateway.fixed_time,
    }]


def test_fake_host_executes_declared_named_scalar_query_with_its_own_filter_grant():
    """命名标量查询按自身过滤授权执行，越权过滤字段被拒绝。"""
    host = FakeHost(plugin_id="sample").declare_model(
        "Report",
        fields={"id": "int", "project_id": "str", "title": "str"},
        operations=("list", "create"),
        readable_fields=("project_id", "title"),
        writable_fields=("project_id", "title"),
        filters={"project_id": ("eq",), "title": ("eq",)},
        named_queries=(
            {
                "name": "reports_by_project_count",
                "result": "scalar",
                "filters": {"project_id": ("eq",)},
                "aggregate": "count",
                "field": "id",
            },
        ),
    )
    repository = host.context().data.repository("Report")
    repository.create(CreateRecord({"project_id": "project-a", "title": "one"}), idempotency_key="a-1")
    repository.create(CreateRecord({"project_id": "project-a", "title": "two"}), idempotency_key="a-2")
    repository.create(CreateRecord({"project_id": "project-b", "title": "three"}), idempotency_key="b-1")

    result = repository.query_named(NamedQueryRequest(
        name="reports_by_project_count",
        filters=DataPredicate.all_of(DataFilter("project_id", "eq", "project-a")),
    ))

    assert result.name == "reports_by_project_count"
    assert result.value == 2
    with pytest.raises(PluginPermissionError):
        repository.query_named(NamedQueryRequest(
            name="reports_by_project_count",
            filters=DataPredicate.all_of(DataFilter("title", "eq", "one")),
        ))


def test_fake_host_enforces_declared_group_limit_for_named_aggregate():
    """命名聚合查询超出声明的分组上限时抛出配额错误。"""
    host = FakeHost(plugin_id="sample").declare_model(
        "Metric",
        fields={"id": "int", "project_id": "str", "value": "int"},
        operations=("list", "create"),
        readable_fields=("project_id", "value"),
        writable_fields=("project_id", "value"),
        filters={"project_id": ("eq",)},
        named_queries=(
            {
                "name": "value_by_project",
                "result": "scalar",
                "aggregate": "sum",
                "field": "value",
                "group_fields": ("project_id",),
                "max_groups": 2,
            },
        ),
    )
    repository = host.context().data.repository("Metric")
    repository.create(CreateRecord({"project_id": "project-a", "value": 2}), idempotency_key="a")
    repository.create(CreateRecord({"project_id": "project-b", "value": 5}), idempotency_key="b")

    result = repository.query_named(NamedQueryRequest(name="value_by_project"))

    assert isinstance(result, PageDTO)
    assert [(record.fields["project_id"], record.fields["value"]) for record in result.records] == [
        ("project-a", 2),
        ("project-b", 5),
    ]
    repository.create(CreateRecord({"project_id": "project-c", "value": 8}), idempotency_key="c")
    with pytest.raises(PluginQuotaError):
        repository.query_named(NamedQueryRequest(name="value_by_project"))


def test_fake_host_auth_two_factor_state_is_bound_to_current_user():
    """二次验证状态查询绑定当前用户，跨用户与非法类型被拒绝。"""
    host = FakeHost(plugin_id="agent-core").with_user(7, username="operator")
    host.gateway.current_user["has_two_factor"] = True

    assert host.context().auth.has_two_factor(7) is True
    with pytest.raises(PluginPermissionError):
        host.context().auth.has_two_factor(8)
    with pytest.raises(PluginValidationError):
        host.context().auth.has_two_factor(True)


def test_fake_host_applies_declared_relation_before_named_aggregation():
    """命名聚合先应用声明的关联过滤，关联过滤字段越权被拒绝。"""
    host = FakeHost(plugin_id='sample').declare_model('Owner',
        fields={'id': 'uuid', 'project_id': 'str'}, operations=('create', 'get', 'list'),
        readable_fields=('id', 'project_id'), writable_fields=('project_id',),
        filters={'project_id': ('eq',)})
    host.declare_model('Item', fields={'id': 'uuid', 'owner_id': 'uuid', 'label': 'str'},
        operations=('create', 'list'), readable_fields=('id', 'owner_id', 'label'),
        writable_fields=('owner_id', 'label'), named_queries=({'name': 'labels', 'result': 'scalar',
            'aggregate': 'count', 'field': 'id', 'group_fields': ['label'], 'max_groups': 10},))
    host.declare_relation('Item', name='owner', target='Owner', direction='forward',
        local_field='owner_id', remote_field='id', cardinality='one', filters={'project_id': ('eq',)})
    owners = host.context().data.repository('Owner')
    items = host.context().data.repository('Item')
    for name in ('own', 'foreign'):
        owner = owners.create(CreateRecord({'project_id': name}), idempotency_key=name)
        items.create(CreateRecord({'owner_id': owner.key.id, 'label': name}), idempotency_key=name)
    result = items.query_named(NamedQueryRequest('labels', related_filters=(
        RelationFilter('owner', (DataFilter('project_id', 'eq', 'own'),)),)))
    assert [(row.fields['label'], row.fields['value']) for row in result.records] == [('own', 1)]
    with pytest.raises(PluginPermissionError):
        items.query_named(NamedQueryRequest('labels', related_filters=(
            RelationFilter('owner', (DataFilter('id', 'eq', 'own'),)),)))
