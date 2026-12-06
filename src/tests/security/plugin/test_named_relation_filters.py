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
    project_id = models.CharField(max_length=40)
    class Meta:
        app_label = 'security_relation_tests'


class RelatedEntry(models.Model):
    record_id = models.IntegerField()
    label = models.CharField(max_length=40)
    class Meta:
        app_label = 'security_relation_tests'


@pytest.fixture
def related_repository(transactional_db):
    with connection.schema_editor() as schema:
        schema.create_model(RelatedRecord)
        schema.create_model(RelatedEntry)
    def grant(name, fields, scope):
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
    RelatedEntry.objects.bulk_create([RelatedEntry(record_id=foreign.id, label='foreign') for _ in range(700)]
        + [RelatedEntry(record_id=own.id, label='own') for _ in range(700)])
    yield repository, records, entries, identity
    PluginModelRegistry.unregister_plugin('related-test')
    with connection.schema_editor() as schema:
        schema.delete_model(RelatedEntry)
        schema.delete_model(RelatedRecord)


def query(project='project-a', relation='record', field='project_id'):
    return NamedQueryRequest('values', related_filters=(RelationFilter(relation, (DataFilter(field, 'eq', project),)),))


def test_relation_filter_scopes_before_aggregation_without_loading_source_rows(related_repository):
    repository, *_ = related_repository
    with CaptureQueriesContext(connection) as sql:
        result = repository.dispatch('Entry', 'query_named', query())
    assert [(row.fields['label'], row.fields['value']) for row in result.records] == [('own', 700)]
    assert len(sql) == 1
    assert repository.dispatch('Entry', 'query_named', query('project-b')).records == ()


@pytest.mark.parametrize('query_request', [query(relation='missing'), query(field='id')])
def test_relation_filter_rejects_undeclared_relation_or_filter(related_repository, query_request):
    repository, *_ = related_repository
    with pytest.raises(PluginPermissionError):
        repository.dispatch('Entry', 'query_named', query_request)


def test_relation_filter_requires_target_read_permission(related_repository):
    _, records, entries, identity = related_repository
    repository = PluginDataRepository(plugin_id='related-test', identity=identity,
        grants=(replace(records, operations=frozenset()), entries))
    with pytest.raises(PluginPermissionError):
        repository.dispatch('Entry', 'query_named', query())


@pytest.mark.parametrize('related', [query().related_filters * 5,
    (tuple.__new__(RelationFilter, ('record', (DataFilter('project_id', 'eq', 'project-a'),) * 9)),),
    ({'relation': 'record'},)])
def test_host_revalidates_forged_relation_query_containers(related_repository, related):
    repository, *_ = related_repository
    forged = tuple.__new__(NamedQueryRequest, ('values', None, {}, related))
    with pytest.raises(PluginValidationError):
        repository.dispatch('Entry', 'query_named', forged)


@pytest.mark.parametrize('factory', [lambda: RelationFilter('record__owner', (DataFilter('id', 'eq', 1),)),
    lambda: RelationFilter('record', ()), lambda: RelationFilter('record', ('invalid',)),
    lambda: NamedQueryRequest('values', related_filters=({'relation': 'record'},)),
    lambda: NamedQueryRequest('values', related_filters=(query().related_filters[0],) * 5)])
def test_relation_filter_rejects_dynamic_paths_loose_types_and_unbounded_queries(factory):
    with pytest.raises((TypeError, ValueError)):
        factory()
