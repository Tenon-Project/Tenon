"""Secret Port 数据库故障的回滚、脱敏与可重试契约。"""

from __future__ import annotations

import pytest
from django.db import OperationalError
from django.test import override_settings

from src.apps.audit.models import Audit
from src.apps.audit.repositories.audit_repository import AuditRepository
from src.apps.core.contracts.audit import AuditRecord
from src.apps.plugin.core.invocation import InvocationContextManager
from src.apps.plugin.models import PluginSecret
from src.apps.plugin.ports.secrets import SecretResolveResult
from src.plugin_sdk.errors import PluginConflictError, PluginUnavailableError

from .test_secret_claim_port_security import LOCMEM_CACHES, _create_plugin, _gateway, _invocation


@pytest.mark.parametrize(('sqlstate', 'expected'), (('40001', True), ('40P01', True), ('08006', False)))
def test_database_conflict_classification_preserves_sqlstate(sqlstate: str, expected: bool) -> None:
    """序列化冲突与死锁可识别，连接故障不冒充并发冲突。"""

    from src.apps.plugin.core.database_errors import is_transient_database_conflict

    class DatabaseCause(Exception):
        """模拟数据库驱动公开的 SQLSTATE 字段。"""

        def __init__(self, state: str) -> None:
            """保存驱动提供的错误状态码。"""
            super().__init__('driver error')
            self.sqlstate = state

    error = OperationalError('database operation failed')
    error.__cause__ = DatabaseCause(sqlstate)
    assert is_transient_database_conflict(error) is expected


@pytest.mark.parametrize('operation', ('claim', 'describe', 'resolve', 'delete_claim'))
@pytest.mark.parametrize('failure', ('locked', 'storage'))
@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_secret_audit_storage_failure_rolls_back_and_can_retry(
    operation: str, failure: str, monkeypatch: pytest.MonkeyPatch,
) -> None:
    """真实 Secret 与审计写后失败均回滚，同一请求可安全恢复。"""

    plugin_id = 'secret-storage-recovery-plugin'
    _create_plugin(plugin_id)
    gateway = _gateway(plugin_id, {'plugin.secret.write', 'plugin.secret.read'})
    with InvocationContextManager(_invocation(plugin_id, None)):
        existing = gateway.call('secrets.claim', 'runtime', 'existing', 'private-value', 'claim-token')
    key = 'new-claim' if operation == 'claim' else 'existing'
    rows = PluginSecret.objects.filter(plugin__name=plugin_id, namespace='runtime', key=key)
    before = list(rows.values('id', 'claim_generation', 'revoked_at', 'last_used_at'))
    success_count = Audit.objects.filter(action_id='plugin.secret.access').count()
    original_create = AuditRepository.create_operation
    failed = False

    def fail_after_audit_write(record: AuditRecord) -> Audit:
        """在真实审计已经写入后注入一次数据库错误。"""

        nonlocal failed
        audit = original_create(record)
        if not failed:
            failed = True
            reason = 'database is locked: private_table' if failure == 'locked' else 'disk I/O error: /private/database.sqlite3'
            raise OperationalError(reason)
        return audit

    def invoke() -> object:
        """以完全相同的请求材料重试当前操作。"""

        if operation == 'claim':
            return gateway.call('secrets.claim', 'runtime', key, 'private-value', 'claim-token')
        if operation == 'delete_claim':
            return gateway.call('secrets.delete_claim', 'runtime', key, 'claim-token', existing['claim_id'], existing['claim_generation'])
        return gateway.call('secrets.' + operation, 'runtime', key)

    monkeypatch.setattr(AuditRepository, 'create_operation', fail_after_audit_write)
    expected_error = PluginConflictError if failure == 'locked' else PluginUnavailableError
    with InvocationContextManager(_invocation(plugin_id, None)):
        with pytest.raises(expected_error) as captured:
            invoke()
    assert captured.value.retryable is True
    for sensitive in ('private_table', '/private/database.sqlite3', 'private-value', 'claim-token'):
        assert sensitive not in str(captured.value)
    assert list(rows.values('id', 'claim_generation', 'revoked_at', 'last_used_at')) == before
    assert Audit.objects.filter(action_id='plugin.secret.access').count() == success_count + 1
    failure_audit = Audit.objects.filter(action_id='plugin.secret.access').latest('id')
    assert failure_audit.extension.payload['result'] == 'failed'
    assert failure_audit.extension.payload['failure_type'] == 'OperationalError'
    with InvocationContextManager(_invocation(plugin_id, None)):
        result = invoke()
        replay = invoke()
    secret = rows.get()
    if operation == 'claim':
        assert isinstance(result, dict) and isinstance(replay, dict)
        assert result['claim_id'] == replay['claim_id'] == str(secret.id)
        assert secret.claim_generation == 1
        assert result['created'] is True and replay['created'] is False
    elif operation == 'delete_claim':
        assert isinstance(result, dict) and isinstance(replay, dict)
        assert result['deleted'] is True and result['stale'] is False
        assert replay['replayed'] is True and replay['stale'] is False
        assert secret.revoked_at is not None
        assert secret.claim_generation == existing['claim_generation']
    else:
        assert secret.revoked_at is None
        assert secret.claim_generation == existing['claim_generation']
        if operation == 'resolve':
            assert isinstance(result, SecretResolveResult) and isinstance(replay, SecretResolveResult)
            assert result.value == replay.value == 'private-value'
            assert result.plugin_id == replay.plugin_id == plugin_id
            assert result.claim_id == replay.claim_id == existing['claim_id']
            assert result.claim_generation == replay.claim_generation == existing['claim_generation']
        else:
            assert isinstance(result, dict) and isinstance(replay, dict)
            assert result['plugin_id'] == replay['plugin_id'] == plugin_id
            assert result['namespace'] == replay['namespace'] == 'runtime'
            assert result['key'] == replay['key'] == key
            assert result['revoked'] is replay['revoked'] is False
            assert 'value' not in result and 'value' not in replay
    expected_outcomes = {
        'claim': ['replayed', 'created'],
        'delete_claim': ['replayed', 'deleted'],
        'describe': ['described', 'described'],
        'resolve': ['resolved', 'resolved'],
    }
    latest_audits = list(Audit.objects.filter(action_id='plugin.secret.access').order_by('-id')[:2])
    assert [audit.extension.payload['result'] for audit in latest_audits] == expected_outcomes[operation]


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_resolve_usage_update_lock_does_not_return_secret_and_recovers(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """用量更新锁必须传播到统一网关，重试前不能返回未确认的材料。"""

    from django.db.models import QuerySet

    plugin_id = 'secret-usage-recovery-plugin'
    _create_plugin(plugin_id)
    gateway = _gateway(plugin_id, {'plugin.secret.write', 'plugin.secret.read'})
    with InvocationContextManager(_invocation(plugin_id, None)):
        claim = gateway.call('secrets.claim', 'runtime', 'existing', 'private-value', 'claim-token')
    original_update = QuerySet.update
    failed = False

    def fail_usage_update(queryset: QuerySet, **fields: object) -> int:
        """只在实际 Secret 用量更新时注入一次锁争用。"""

        nonlocal failed
        if queryset.model is PluginSecret and 'last_used_at' in fields and not failed:
            failed = True
            raise OperationalError('database is locked: private_table')
        return original_update(queryset, **fields)

    monkeypatch.setattr(QuerySet, 'update', fail_usage_update)
    with InvocationContextManager(_invocation(plugin_id, None)):
        with pytest.raises(PluginConflictError) as captured:
            gateway.call('secrets.resolve', 'runtime', 'existing')
        assert captured.value.retryable is True
        assert PluginSecret.objects.get(pk=claim['claim_id']).last_used_at is None
        result = gateway.call('secrets.resolve', 'runtime', 'existing')
    assert isinstance(result, SecretResolveResult)
    assert result.value == 'private-value'
    assert result.claim_id == claim['claim_id']
    assert result.claim_generation == claim['claim_generation']
    assert PluginSecret.objects.get(pk=claim['claim_id']).last_used_at is not None
