"""插件批量创建（create_many）安全测试：scope 强制、重放冲突、原子回滚与 manifest 审批独立。"""
from dataclasses import replace

import pytest
from django.db import connection, models

from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
from src.apps.plugin.core.data_contracts import ConcurrencyGrant, ModelScopeGrant, PluginModelGrant
from src.apps.plugin.core.data_repository import PluginDataRepository
from src.apps.plugin.core.database import PluginModelRegistry
from src.plugin_sdk.data import CreateRecord
from src.plugin_sdk.errors import PluginConflictError, PluginPermissionError, PluginValidationError

pytestmark = pytest.mark.django_db(transaction=True)


class _BatchRecord(models.Model):
    """批量创建测试记录模型：含自然唯一约束与幂等键。"""

    project_id = models.CharField(max_length=32)
    user_id = models.IntegerField()
    status = models.CharField(max_length=20)
    idempotency_key = models.CharField(max_length=128, unique=True)

    class Meta:
        app_label = 'plugin'
        db_table = 'test_plugin_verified_bulk_record'
        unique_together = (('project_id', 'user_id', 'status'),)


@pytest.fixture
def repository():
    """建测试表并注册模型授权，返回仓储、授权与调用身份；用毕删表反注册。"""
    plugin = 'test-batch'
    with connection.schema_editor() as editor:
        editor.create_model(_BatchRecord)
    PluginModelRegistry.register(plugin, 'BatchRecord', _BatchRecord)
    grant = PluginModelGrant(name='BatchRecord', table=_BatchRecord._meta.db_table,
        declared_fields=frozenset({'id','project_id','user_id','status','idempotency_key'}),
        operations=frozenset({'create','create_many'}), readable_fields=frozenset({'id','project_id','user_id','status'}),
        writable_fields=frozenset({'project_id','user_id','status'}), filters=(), ordering=(), max_page_size=100,
        scope=ModelScopeGrant(kind='user_project',project_field='project_id',user_field='user_id'),
        concurrency=ConcurrencyGrant(idempotency_field='idempotency_key'))
    identity=PluginInvocationIdentity(caller_plugin_id=plugin, final_user_id=1, project_ids=('p1',),
        invocation_id='test-batch-request', source='worker')
    try:
        yield PluginDataRepository(plugin_id=plugin, identity=identity, grants=(grant,)), grant, identity
    finally:
        PluginModelRegistry.unregister_plugin(plugin)
        with connection.schema_editor() as editor:
            editor.delete_model(_BatchRecord)


def entry(key, status, *, project='p1', user=1):
    """构造批量创建条目（幂等键 + 记录数据）。"""
    return key, CreateRecord({'project_id':project,'user_id':user,'status':status})


def test_create_many_enforces_scope_and_replay_and_is_atomic(repository):
    """批量创建强制 scope 与重放语义，失败整批回滚且不泄漏隐藏行。"""
    repo, grant, identity = repository
    def create(*entries):
        """调用仓储 create_many 派发。"""
        return repo.dispatch('BatchRecord','create_many',entries)
    a, b = entry('a','ready'), entry('b','queued')
    assert create(a,a,b)==3
    assert create(a,b)==2
    assert _BatchRecord.objects.count()==2
    with pytest.raises(PluginPermissionError):
        create(entry('c','third'), entry('x','forged',project='p2'))
    with pytest.raises(PluginPermissionError):
        create(entry('c','third'), entry('x','forged',user=2))
    with pytest.raises(PluginConflictError):
        create(entry('c','third'), entry('a','changed'))
    with pytest.raises(PluginConflictError):
        create(entry('c','third'), entry('c','different'))
    assert not _BatchRecord.objects.filter(idempotency_key='c').exists()
    # Existing hidden row with global unique key must not be reused or exposed;
    # conflict after bulk insert must roll back the other visible row as well.
    _BatchRecord.objects.create(project_id='p2',user_id=2,status='secret',idempotency_key='hidden')
    with pytest.raises(PluginConflictError):
        create(entry('c','third'),entry('hidden','visible'))
    assert not _BatchRecord.objects.filter(idempotency_key='c').exists()
    assert _BatchRecord.objects.get(idempotency_key='hidden').status=='secret'
    # Natural UNIQUE constraint is distinct from the idempotency key.
    with pytest.raises(PluginConflictError):
        create(entry('c','third'),entry('d','ready'))
    assert not _BatchRecord.objects.filter(idempotency_key__in=['c','d']).exists()
    with pytest.raises(PluginValidationError):
        create(*([a]*201))
    for permissions in (frozenset({'create'}),frozenset({'create_many'}),frozenset()):
        forbidden=PluginDataRepository(plugin_id='test-batch',identity=identity,grants=(replace(grant,operations=permissions),))
        with pytest.raises(PluginPermissionError):
            forbidden.dispatch('BatchRecord','create_many',(entry('x','forged'),))
    assert _BatchRecord.objects.count()==3


def test_batch_create_manifest_has_its_own_write_approval():
    """manifest 的 create_many 拥有独立审批 id 与风险等级，能力集按审批逐项授予。"""
    from src.apps.plugin.core.capabilities import build_runtime_capability_set
    from src.apps.plugin.core.manifest_v2 import normalize_api_v2_data_contract
    from src.apps.plugin.permissions import get_manifest_approval_ids, get_permissions_requiring_approval
    manifest={'api_version':2,'database_models':[{'name':'BatchRecord','table':'records',
        'fields':{'status':{'type':'str'},'idempotency_key':{'type':'str'}},
        'access':{'operations':['create','create_many'],'readable_fields':['id','status'],
            'writable_fields':['status'],'scope':{'kind':'plugin'},
            'concurrency':{'idempotency_field':'idempotency_key'}}}]}
    contract=normalize_api_v2_data_contract(manifest)
    assert contract.plugin_models[0].approval_ids==('data:BatchRecord:create','data:BatchRecord:create_many')
    assert 'data:BatchRecord:create_many' in get_manifest_approval_ids(manifest)
    details=get_permissions_requiring_approval(manifest)
    assert next(item for item in details if item['permission']=='data:BatchRecord:create_many')['risk']=='medium'
    denied=build_runtime_capability_set('test-batch',manifest,[],('data:BatchRecord:create',))
    assert denied.plugin_models[0].operations==frozenset({'create'})
    approved=build_runtime_capability_set('test-batch',manifest,[],tuple(contract.plugin_models[0].approval_ids))
    assert approved.plugin_models[0].operations==frozenset({'create','create_many'})
    manifest['database_models'][0]['access']['operations']=['create_many']
    with pytest.raises(ValueError,match='同时声明 create'):
        normalize_api_v2_data_contract(manifest)


@pytest.mark.postgresql
def test_postgresql_concurrent_batch_replay_and_conflict(repository):
    """PostgreSQL 并发事务下批量重放幂等，冲突批次原子回滚。"""
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    from django.db import connections,close_old_connections
    if connection.vendor!='postgresql':pytest.skip('requires PostgreSQL transaction concurrency')
    repo,_,_=repository;barrier=Barrier(2)
    def perform(entries):
        """并发执行一次批量派发，冲突转译为 'conflict' 标记。"""
        close_old_connections()
        try:
            barrier.wait(timeout=10)
            return repo.dispatch('BatchRecord','create_many',entries)
        except PluginConflictError:
            return 'conflict'
        finally:connections.close_all()
    with ThreadPoolExecutor(max_workers=2) as pool:
        assert list(pool.map(perform,[(entry('replay','ready'),),(entry('replay','ready'),)]))==[1,1]
    assert _BatchRecord.objects.filter(idempotency_key='replay').count()==1
    barrier=Barrier(2)
    with ThreadPoolExecutor(max_workers=2) as pool:
        results=list(pool.map(perform,[(entry('conflict','first'),entry('extra-first','x')),
                                     (entry('conflict','second'),entry('extra-second','y'))]))
    assert sorted(map(str,results))==['2','conflict']
    assert _BatchRecord.objects.filter(idempotency_key='conflict').count()==1
    assert _BatchRecord.objects.filter(idempotency_key__in=['extra-first','extra-second']).count()==1
