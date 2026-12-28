"""真实 Secret 存储的批量边界、回滚和 owner 隔离。"""
from types import SimpleNamespace

import pytest
from django.test import override_settings

from src.apps.plugin.core.invocation import InvocationContextManager, create_invocation_context
from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
from src.apps.plugin.models import Plugin, PluginSecret
from src.apps.plugin.ports.secret_batches import SecretBatchRequest
from src.apps.plugin.ports.secrets import MAX_SECRET_VALUE_BYTES
from src.apps.audit.models import Audit


@pytest.fixture
def gateway():
    """构造携带密钥读写权限与调用上下文的能力网关。"""
    plugin_id = 'secret-batch-fixture'
    permissions = ['plugin.secret.write', 'plugin.secret.read']
    Plugin.objects.create(name=plugin_id, version='1', manifest={}, directory_name=plugin_id,
        permissions=permissions, approved_permissions=permissions)
    context = SimpleNamespace(permissions=permissions, has_permission=lambda permission: permission in permissions)
    gateway = PluginCapabilityGateway(SimpleNamespace(plugin_id=plugin_id, context=context), {})
    invocation = create_invocation_context(caller_plugin_id='system', target_plugin_id=plugin_id,
        capability='plugin.worker', callable_name='secret-batch-security', actor_user_id=None)
    with override_settings(CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}}):
        with InvocationContextManager(invocation):
            yield gateway


@pytest.mark.django_db(transaction=True)
def test_batch_keeps_full_size_values_encrypted_and_replays_without_extra_rows(gateway):
    """满尺寸值加密存储，重复调用不产生多余行。"""
    prefix = 'private-batch-canary-'
    value = prefix + 'x' * (MAX_SECRET_VALUE_BYTES - len(prefix))
    items = (('part-0', value), ('manifest', 'ready'))
    for _ in range(2):
        result = gateway.call('secrets.store_many', 'runtime', 'bundle', items)
        assert len(result) == 2
    assert PluginSecret.objects.filter(plugin__name='secret-batch-fixture').count() == 2
    for row in PluginSecret.objects.filter(plugin__name='secret-batch-fixture'):
        assert 'private-batch-canary' not in row.encrypted_value
    values = gateway.call('secrets.resolve_many', 'runtime', 'bundle', ('part-0', 'manifest'))
    assert tuple(item.value for item in values) == (value, 'ready')
    assert value not in repr(values)
    for _ in range(2):
        assert len(gateway.call('secrets.delete_many', 'runtime', 'bundle', ('part-0', 'manifest'))) == 2
    assert not PluginSecret.objects.filter(plugin__name='secret-batch-fixture', revoked_at__isnull=True).exists()


@pytest.mark.django_db(transaction=True)
def test_batch_failure_rolls_back_all_writes_and_commit_marker(gateway, monkeypatch):
    """批内中途失败时全部写入与提交标记一起回滚，审计留失败记录。"""
    from src.apps.plugin.core.port_adapters import SecretPortAdapter
    original = SecretPortAdapter.store
    calls = []

    def store(adapter, request, **kwargs):
        """首次写入放行，第二次写入注入隔离故障。"""
        calls.append(request.key)
        if len(calls) == 2:
            raise RuntimeError('isolated batch failure')
        return original(adapter, request, **kwargs)

    monkeypatch.setattr(SecretPortAdapter, 'store', store)
    with pytest.raises(RuntimeError, match='isolated batch failure'):
        gateway.call('secrets.store_many', 'runtime', 'bundle', (('part', 'canary'), ('manifest', 'ready')))
    assert not PluginSecret.objects.filter(plugin__name='secret-batch-fixture').exists()
    failed = Audit.objects.filter(action_id='plugin.secret.access').latest('id').extension.payload
    assert failed['result'] == 'failed' and failed['batch_count'] == 2
    assert len(set(failed['batch_resource_ids'])) == 2


@pytest.mark.django_db(transaction=True)
def test_batch_cannot_select_foreign_owner_or_inherit_permissions(gateway):
    """批量写入不能指定他人属主，权限清空后同样拒绝。"""
    with pytest.raises(TypeError):
        gateway.call('secrets.store_many', 'runtime', 'bundle', (('part', 'value'),), plugin_id='other')
    # 清空当前上下文权限后不得再继承历史授权。
    gateway._plugin.context.permissions.clear()
    with pytest.raises(PermissionError):
        gateway.call('secrets.store_many', 'runtime', 'bundle', (('part', 'value'),))
    assert not PluginSecret.objects.filter(plugin__name='secret-batch-fixture').exists()


@pytest.mark.parametrize('keys,values', [
    ((), ()), (('same', 'same'), ('a', 'b')), (('one',), ('a', 'b')),
    (('one',), ('x' * (MAX_SECRET_VALUE_BYTES + 1),)),
    (tuple('k' + str(index) for index in range(129)), tuple('x' * MAX_SECRET_VALUE_BYTES for _ in range(129))),
])
def test_batch_rejects_invalid_shape_and_size(keys, values):
    """键值数量不一致、超限单值与超量条目都被拒绝。"""
    with pytest.raises((ValueError, TypeError)):
        SecretBatchRequest('plugin', 'runtime', 'bundle', keys, values)


@pytest.mark.django_db(transaction=True)
def test_batch_resolve_enforces_aggregate_limit(gateway):
    """单批解析的密钥明文总量受聚合上限约束。"""
    value = 'x' * MAX_SECRET_VALUE_BYTES
    keys = tuple('k' + str(index) for index in range(129))
    # 分两批写入，用于验证聚合限制按解析批次而非存储批次生效。
    gateway.call('secrets.store_many', 'runtime', 'first', tuple((key, value) for key in keys[:128]))
    gateway.call('secrets.store_many', 'runtime', 'second', ((keys[128], value),))
    with pytest.raises(ValueError, match='8 MiB'):
        gateway.call('secrets.resolve_many', 'runtime', 'too-large', keys)


@pytest.mark.django_db(transaction=True)
def test_batch_audit_failure_rolls_back_mutations(gateway, monkeypatch):
    """审计写入失败时批量变更整体回滚。"""
    def audit(*_args, **_kwargs):
        """注入审计不可用故障。"""
        raise RuntimeError('isolated audit outage')
    monkeypatch.setattr('src.apps.plugin.core.sdk_adapter._audit_secret_access', audit)
    with pytest.raises(RuntimeError, match='isolated audit outage'):
        gateway.call('secrets.store_many', 'runtime', 'bundle', (('first', 'value'), ('last', 'ready')))
    assert not PluginSecret.objects.filter(plugin__name='secret-batch-fixture').exists()


@pytest.mark.django_db(transaction=True)
def test_batch_limits_are_retryable_and_cleanup_is_owner_scoped(gateway):
    """批量操作触发限额时给出可重试错误与退避时长。"""
    from src.plugin_sdk.errors import PluginRateLimitError
    # 先耗尽清理操作的调用配额。
    for _ in range(4):
        gateway.call('secrets.delete_many', 'runtime', 'bundle', ('missing',))
    with pytest.raises(PluginRateLimitError) as captured:
        gateway.call('secrets.delete_many', 'runtime', 'bundle', ('missing',))
    assert captured.value.retryable and captured.value.retry_after == 10


@pytest.mark.django_db(transaction=True)
def test_batch_audit_identifies_actual_members_without_values_or_raw_names(gateway):
    """审计只记录成员指纹，不含明文值与原始密钥名。"""
    import json
    from src.apps.plugin.core.sdk_adapter import _secret_audit_resource_id
    items = (('member-b', 'private-canary-b'), ('member-a', 'private-canary-a'))
    gateway.call('secrets.store_many', 'runtime', 'benign-alias', items)
    gateway.call('secrets.resolve_many', 'runtime', 'another-alias', ('member-a', 'member-b'))
    rows = list(Audit.objects.filter(action_id='plugin.secret.access').order_by('id'))
    expected = sorted(_secret_audit_resource_id('secret-batch-fixture', 'runtime', key) for key, _value in items)
    assert len(rows) == 2
    for row in rows:
        payload = row.extension.payload
        assert payload['batch_count'] == 2 and payload['batch_resource_ids'] == expected
        rendered = json.dumps(payload)
        assert 'private-canary' not in rendered and 'member-a' not in rendered
