"""插件关系过滤器与命名查询的安全边界测试。

覆盖关系过滤在聚合前生效、未声明关系或过滤字段被拒绝、
目标读权限校验，以及宿主对伪造容器的重新校验。
"""
from dataclasses import replace

import pytest
from django.db import connection, models
from django.test.utils import CaptureQueriesContext

from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
from src.apps.plugin.core.data_contracts import ConcurrencyGrant, ModelScopeGrant, NamedQueryGrant, PluginModelGrant, RelationGrant
from src.apps.plugin.core.data_repository import PluginDataRepository
from src.apps.plugin.core.database import PluginModelRegistry
from src.plugin_sdk.data import DataFilter, NamedQueryRequest, RelationFilter
from src.plugin_sdk.errors import PluginPermissionError, PluginValidationError


class RelatedRecord(models.Model):
    """关系测试用的主记录模型。"""

    project_id = models.CharField(max_length=40)
    class Meta:
        app_label = 'security_relation_tests'


class RelatedEntry(models.Model):
    """关系测试用的关联条目模型。"""

    record_id = models.IntegerField()
    label = models.CharField(max_length=40)
    class Meta:
        app_label = 'security_relation_tests'


@pytest.fixture
def related_repository(transactional_db):
    """建表、注册模型并准备跨项目与大量条目的测试数据。"""
    with connection.schema_editor() as schema:
        schema.create_model(RelatedRecord)
        schema.create_model(RelatedEntry)
    def grant(name, fields, scope):
        """构造只读数据模型授权。"""
        return PluginModelGrant(name=name, table=name.lower(), declared_fields=frozenset(fields),
            operations=frozenset({'get', 'list'}), readable_fields=frozenset(fields),
            writable_fields=frozenset(), filters=(), ordering=frozenset(), max_page_size=100,
            scope=scope, concurrency=ConcurrencyGrant())
    records = grant('Record', ('id', 'project_id'), ModelScopeGrant(kind='project', project_field='project_id'))
    entries = replace(grant('Entry', ('id', 'record_id', 'label'), ModelScopeGrant(kind='plugin')),
        relations=(RelationGrant(name='record', target='Record', direction='forward', local_field='record_id',
            remote_field='id', cardinality='one', operations=frozenset({'read'}),
            filters=(('project_id', frozenset({'eq'})),)),),
        named_queries=(NamedQueryGrant(name='values', result='scalar', aggregate='count', field='id',
            group_fields=('label',), max_groups=10),))
    PluginModelRegistry.register('related-test', 'Record', RelatedRecord)
    PluginModelRegistry.register('related-test', 'Entry', RelatedEntry)
    identity = PluginInvocationIdentity(caller_plugin_id='related-test', final_user_id=7,
        project_ids=('project-a',), invocation_id='request', source='event')
    repository = PluginDataRepository(plugin_id='related-test', identity=identity, grants=(records, entries))
    own = RelatedRecord.objects.create(project_id='project-a')
    foreign = RelatedRecord.objects.create(project_id='project-b')
    # 每个项目各 700 条，用于验证聚合不会被分页上限截断。
    RelatedEntry.objects.bulk_create([RelatedEntry(record_id=foreign.id, label='foreign') for _ in range(700)]
        + [RelatedEntry(record_id=own.id, label='own') for _ in range(700)])
    yield repository, records, entries, identity
    PluginModelRegistry.unregister_plugin('related-test')
    with connection.schema_editor() as schema:
        schema.delete_model(RelatedEntry)
        schema.delete_model(RelatedRecord)


def test_grouped_queries_share_one_scoped_statement(related_repository):
    _, records, _, identity = related_repository
    count = NamedQueryGrant(name="row_count", result="scalar", aggregate="count", field="id",
                            group_fields=("project_id",), max_groups=10)
    maximum = replace(count, name="max_id", aggregate="max")
    foreign_scope = replace(count, name="other", group_fields=("id",))
    grant = replace(records, named_queries=(count, maximum, foreign_scope))
    repository = PluginDataRepository(plugin_id="related-test", identity=identity, grants=(grant,))
    requests = (NamedQueryRequest("row_count"), NamedQueryRequest("max_id"))
    with CaptureQueriesContext(connection) as sql:
        page = repository.dispatch("Record", "query_grouped", requests)
    assert len(sql) == 1
    assert page.total == 1
    assert page.records[0].fields["project_id"] == "project-a"
    assert page.records[0].fields["row_count"] == 1
    assert page.records[0].fields["max_id"] == RelatedRecord.objects.get(project_id="project-a").pk
    for name in ("undeclared", "other", "row_count"):
        with pytest.raises(PluginPermissionError):
            repository.dispatch("Record", "query_grouped", requests + (NamedQueryRequest(name),))
    with pytest.raises(PluginValidationError):
        repository.dispatch("Record", "query_grouped", (query(),))


def query(project='project-a', relation='record', field='project_id'):
    """构造带关系过滤的命名查询请求。"""
    return NamedQueryRequest('values', related_filters=(RelationFilter(relation, (DataFilter(field, 'eq', project),)),))


def test_relation_filter_scopes_before_aggregation_without_loading_source_rows(related_repository):
    """关系过滤在聚合前生效，单条 SQL 完成且不加载源行。"""
    repository, *_ = related_repository
    with CaptureQueriesContext(connection) as sql:
        result = repository.dispatch('Entry', 'query_named', query())
    assert [(row.fields['label'], row.fields['value']) for row in result.records] == [('own', 700)]
    assert len(sql) == 1
    # 换一个项目即查不到数据，证明过滤条件真实下推。
    assert repository.dispatch('Entry', 'query_named', query('project-b')).records == ()


@pytest.mark.parametrize('query_request', [query(relation='missing'), query(field='id')])
def test_relation_filter_rejects_undeclared_relation_or_filter(related_repository, query_request):
    """未声明的关系名或过滤字段被拒绝。"""
    repository, *_ = related_repository
    with pytest.raises(PluginPermissionError):
        repository.dispatch('Entry', 'query_named', query_request)


def test_relation_filter_requires_target_read_permission(related_repository):
    """缺少目标模型读权限时关系查询被拒绝。"""
    _, records, entries, identity = related_repository
    repository = PluginDataRepository(plugin_id='related-test', identity=identity,
        grants=(replace(records, operations=frozenset()), entries))
    with pytest.raises(PluginPermissionError):
        repository.dispatch('Entry', 'query_named', query())


@pytest.mark.parametrize('related', [query().related_filters * 5,
    (tuple.__new__(RelationFilter, ('record', (DataFilter('project_id', 'eq', 'project-a'),) * 9)),),
    ({'relation': 'record'},)])
def test_host_revalidates_forged_relation_query_containers(related_repository, related):
    """宿主重新校验伪造的关系过滤容器，超限或类型不符即拒绝。"""
    repository, *_ = related_repository
    forged = tuple.__new__(NamedQueryRequest, ('values', None, {}, related))
    with pytest.raises(PluginValidationError):
        repository.dispatch('Entry', 'query_named', forged)


@pytest.mark.parametrize('factory', [lambda: RelationFilter('record__owner', (DataFilter('id', 'eq', 1),)),
    lambda: RelationFilter('record', ()), lambda: RelationFilter('record', ('invalid',)),
    lambda: NamedQueryRequest('values', related_filters=({'relation': 'record'},)),
    lambda: NamedQueryRequest('values', related_filters=(query().related_filters[0],) * 5)])
def test_relation_filter_rejects_dynamic_paths_loose_types_and_unbounded_queries(factory):
    """动态路径、宽松类型与无界关系数量在构造阶段即被拒绝。"""
    with pytest.raises((TypeError, ValueError)):
        factory()
