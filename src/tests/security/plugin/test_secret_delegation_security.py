"""密钥委托签发与接收的安全边界测试。

覆盖保留源委托在源轮换或撤销后的副本回放、源期限缩短的复核、
加密准备与事务之间源变动的拦截、目标写入失败后的联合回滚，
以及接收期望不匹配时的失败关闭、明文不外泄与朴素源期限不被延长。
"""
from __future__ import annotations

from datetime import datetime
from types import SimpleNamespace

import pytest
from django.test import override_settings

from src.apps.plugin.core.secret_delegation_adapter import SecretDelegationPortAdapter
from src.apps.plugin.ports.secret_delegation import (
    SecretDelegationAcceptRequest,
    SecretDelegationIssueRequest,
)

_SOURCE_PLUGIN_ID = "sample-source"
_TARGET_PLUGIN_ID = "sample-target"


def _retained_environment():
    """创建真实宿主 Secret 与固定三百秒保留源委托。"""
    from datetime import timezone
    from src.apps.plugin.models import Plugin
    from src.apps.plugin.core.port_adapters import SecretPortAdapter
    from src.apps.plugin.ports.secrets import SecretWriteRequest

    for name in (_SOURCE_PLUGIN_ID, _TARGET_PLUGIN_ID):
        Plugin.objects.create(name=name, version='1.0.0', manifest={}, directory_name=name,
            permissions=['plugin.secret.write', 'plugin.secret.read'], approved_permissions=['plugin.secret.write', 'plugin.secret.read'])
    now = int(datetime.now(timezone.utc).timestamp())
    secrets = SecretPortAdapter()
    secrets.store(SecretWriteRequest(plugin_id=_SOURCE_PLUGIN_ID, namespace='original', key='reader', value='initial-credential'))
    adapter = SecretDelegationPortAdapter(secret_port=secrets, signing_key=b'neutral-retained-secret-test-key', clock=lambda: now)
    lease = adapter.issue(SecretDelegationIssueRequest(issuer_plugin_id=_SOURCE_PLUGIN_ID, target_plugin_id=_TARGET_PLUGIN_ID,
        source_namespace='original', source_key='reader', target_namespace='consumer', target_key='job-1',
        purpose='read-source', expires_at=now + 300, retain_source=True))
    return secrets, adapter, SecretDelegationAcceptRequest(_TARGET_PLUGIN_ID, lease.token, 'consumer', 'job-1', 'read-source'), now


@pytest.mark.parametrize('change', ['rotate', 'revoke', 'shorten'])
@pytest.mark.django_db(transaction=True)
@override_settings(CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}})
def test_retained_copy_replay_does_not_depend_on_the_current_source(change):
    """首次回执丢失后，活动副本可独立于源轮换或撤销恢复。"""
    from datetime import timezone
    from src.apps.plugin.ports.secrets import SecretDeleteRequest, SecretWriteRequest, SecretLookupRequest

    secrets, adapter, request, now = _retained_environment()
    first = adapter.accept(request)
    if change == 'revoke':
        secrets.delete(SecretDeleteRequest(_SOURCE_PLUGIN_ID, 'original', 'reader'))
    else:
        secrets.store(SecretWriteRequest(_SOURCE_PLUGIN_ID, 'original', 'reader',
            'replacement-credential', expires_at=datetime.fromtimestamp(now + 60, timezone.utc) if change == 'shorten' else None))
    replay = adapter.accept(request)
    assert (replay.claim_id, replay.claim_generation, replay.claim_token) == (first.claim_id, first.claim_generation, first.claim_token)
    assert not replay.created and replay.reference.expires_at == first.reference.expires_at
    assert secrets.resolve(SecretLookupRequest(_TARGET_PLUGIN_ID, 'consumer', 'job-1')).value == 'initial-credential'


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}})
def test_retained_first_accept_rechecks_shortened_source_expiry():
    """签发后的源期限缩短不能被固定委托期限绕过。"""
    from datetime import timezone
    from src.apps.plugin.models import PluginSecret
    from src.apps.plugin.ports.secrets import SecretWriteRequest

    secrets, adapter, request, now = _retained_environment()
    secrets.store(SecretWriteRequest(_SOURCE_PLUGIN_ID, 'original', 'reader', 'short-lived',
        expires_at=datetime.fromtimestamp(now + 60, timezone.utc)))
    with pytest.raises(PermissionError, match='source_expiry_changed'):
        adapter.accept(request)
    assert not PluginSecret.objects.filter(plugin__name=_TARGET_PLUGIN_ID).exists()


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}})
def test_retained_accept_rejects_source_changed_after_crypto_preparation(monkeypatch):
    """加密准备与事务之间的源变动不能生成过长期限的副本。"""
    from datetime import timezone
    from src.apps.plugin.models import PluginSecret

    secrets, adapter, request, now = _retained_environment()
    prepare = secrets.prepare_write

    def shorten(value):
        """在事务外完成加密准备后缩短源期限。"""
        from django.db import connection
        assert not connection.in_atomic_block
        prepared = prepare(value)
        PluginSecret.objects.filter(plugin__name=_SOURCE_PLUGIN_ID).update(expires_at=datetime.fromtimestamp(now + 60, timezone.utc))
        return prepared

    monkeypatch.setattr(secrets, 'prepare_write', shorten)
    with pytest.raises(PermissionError, match='source_unavailable'):
        adapter.accept(request)
    assert not PluginSecret.objects.filter(plugin__name=_TARGET_PLUGIN_ID).exists()


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}})
def test_retained_target_write_failure_rolls_back_source_usage_and_target(monkeypatch):
    """真实目标写入后的异常使副本及源使用戳共同回滚。"""
    from src.apps.plugin.models import PluginSecret

    secrets, adapter, request, _ = _retained_environment()
    claim = secrets.claim

    def failed(value, **kwargs):
        """认领成功后注入目标持久化故障。"""
        claim(value, **kwargs)
        raise RuntimeError('target persistence failed')

    monkeypatch.setattr(secrets, 'claim', failed)
    with pytest.raises(RuntimeError, match='persistence failed'):
        adapter.accept(request)
    assert not PluginSecret.objects.filter(plugin__name=_TARGET_PLUGIN_ID).exists()
    assert PluginSecret.objects.get(plugin__name=_SOURCE_PLUGIN_ID).last_used_at is None


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}})
def test_retained_delegation_claim_is_atomic_expiring_and_does_not_consume_or_overwrite_source():
    """认领原子且幂等，副本按委托期限过期，源 Secret 不被消耗或覆盖。"""
    from datetime import timezone
    from src.apps.plugin.models import Plugin, PluginSecret
    from src.apps.plugin.core.port_adapters import SecretPortAdapter
    from src.apps.plugin.ports.secrets import SecretWriteRequest, SecretLookupRequest, SecretCompareDeleteRequest
    from src.plugin_sdk.errors import PluginConflictError

    for name in (_SOURCE_PLUGIN_ID, _TARGET_PLUGIN_ID):
        Plugin.objects.create(name=name, version='1.0.0', manifest={}, directory_name=name,
            permissions=['plugin.secret.write', 'plugin.secret.read'], approved_permissions=['plugin.secret.write', 'plugin.secret.read'])
    now = int(datetime.now(timezone.utc).timestamp())
    secrets = SecretPortAdapter()
    secrets.store(SecretWriteRequest(plugin_id=_SOURCE_PLUGIN_ID, namespace='original', key='reader', value='persistent-read-credential'))
    adapter = SecretDelegationPortAdapter(secret_port=secrets, signing_key=b'neutral-retained-secret-test-key', clock=lambda: now)
    issue = SecretDelegationIssueRequest(issuer_plugin_id=_SOURCE_PLUGIN_ID, target_plugin_id=_TARGET_PLUGIN_ID,
        source_namespace='original', source_key='reader', target_namespace='consumer', target_key='job-1',
        purpose='read-source', expires_at=now + 300, retain_source=True)
    lease = adapter.issue(issue)
    request = SecretDelegationAcceptRequest(_TARGET_PLUGIN_ID, lease.token, 'consumer', 'job-1', 'read-source')
    first = adapter.accept(request)
    replay = adapter.accept(request)
    assert first.claim_id == replay.claim_id and not replay.created
    assert secrets.resolve(SecretLookupRequest(_SOURCE_PLUGIN_ID, 'original', 'reader')).value == 'persistent-read-credential'
    assert first.reference.expires_at.timestamp() == now + 300
    assert PluginSecret.objects.filter(plugin__name=_TARGET_PLUGIN_ID).count() == 1
    another = adapter.issue(SecretDelegationIssueRequest(issuer_plugin_id=_SOURCE_PLUGIN_ID, target_plugin_id=_TARGET_PLUGIN_ID,
        source_namespace='original', source_key='reader', target_namespace='consumer', target_key='job-1',
        purpose='read-source', expires_at=now + 299, retain_source=True))
    with pytest.raises(PluginConflictError):
        adapter.accept(SecretDelegationAcceptRequest(_TARGET_PLUGIN_ID, another.token, 'consumer', 'job-1', 'read-source'))
    removed = secrets.delete_claim(SecretCompareDeleteRequest(plugin_id=_TARGET_PLUGIN_ID, namespace='consumer', key='job-1',
        claim_token=first.claim_token, claim_id=first.claim_id, claim_generation=first.claim_generation))
    assert removed.deleted
    with pytest.raises(PluginConflictError):
        adapter.accept(request)
    assert secrets.resolve(SecretLookupRequest(_SOURCE_PLUGIN_ID, 'original', 'reader')).value == 'persistent-read-credential'


class _Secrets:
    """内存版密钥端口替身，用于隔离数据库观察委托行为。"""

    def __init__(self):
        """初始化明文表、元数据表与源期限占位。"""
        self.values = {}
        self.metadata = {}
        self.source_expiry = None

    def describe(self, request):
        """返回指定密钥的元数据描述，缺失时抛 KeyError。"""
        identity = (request.plugin_id, request.namespace, request.key)
        if identity not in self.values:
            raise KeyError("missing")
        return SimpleNamespace(
            plugin_id=request.plugin_id,
            namespace=request.namespace,
            key=request.key,
            secret_ref=f"plugin-secret://{request.plugin_id}/{request.namespace}/{request.key}",
            metadata=dict(self.metadata.get(identity, {})),
            expires_at=self.source_expiry,
            revoked=False,
        )

    def resolve(self, request):
        """返回带明文的完整描述。"""
        described = self.describe(request)
        return SimpleNamespace(**vars(described), value=self.values[
            (request.plugin_id, request.namespace, request.key)
        ])

    def store(self, request):
        """写入新密钥，目标位置已存在即断言失败。"""
        identity = (request.plugin_id, request.namespace, request.key)
        if identity in self.values:
            # 委托接收不得覆盖已存在的目标密钥。
            raise AssertionError("delegation must not overwrite a target Secret")
        self.values[identity] = request.value
        self.metadata[identity] = dict(request.metadata)
        return self.describe(SimpleNamespace(
            plugin_id=request.plugin_id,
            namespace=request.namespace,
            key=request.key,
        ))

    def delete(self, request):
        """删除密钥并清理元数据，返回是否命中。"""
        identity = (request.plugin_id, request.namespace, request.key)
        self.metadata.pop(identity, None)
        return self.values.pop(identity, None) is not None


def _accept(token: str, **changes) -> SecretDelegationAcceptRequest:
    """构造委托接收请求，可按字段覆盖默认期望。"""
    values = {
        "target_plugin_id": _TARGET_PLUGIN_ID,
        "token": token,
        "expected_target_namespace": "project-p1",
        "expected_target_key": "workspace-snapshot-11111111-1111-1111-1111-111111111111",
        "expected_purpose": "git-source-archive",
    }
    values.update(changes)
    return SecretDelegationAcceptRequest(**values)


def test_secret_delegation_fails_closed_before_copy_and_never_returns_plaintext():
    """期望不匹配时失败关闭且不复制，回执只给引用不给明文。"""
    secrets = _Secrets()
    source = (_SOURCE_PLUGIN_ID, "source-archive", "submission-1")
    target = (
        _TARGET_PLUGIN_ID,
        "project-p1",
        "workspace-snapshot-11111111-1111-1111-1111-111111111111",
    )
    secrets.values[source] = "oauth-access-secret"
    now = {"value": 1_000}
    adapter = SecretDelegationPortAdapter(
        secret_port=secrets,
        signing_key=b"security-test-secret-delegation-key",
        clock=lambda: now["value"],
    )
    lease = adapter.issue(SecretDelegationIssueRequest(
        issuer_plugin_id=source[0],
        target_plugin_id=target[0],
        source_namespace=source[1],
        source_key=source[2],
        target_namespace=target[1],
        target_key=target[2],
        purpose="git-source-archive",
        expires_at=1_300,
    ))

    with pytest.raises(PermissionError, match="expectation"):
        adapter.accept(_accept(
            lease.token,
            expected_target_namespace="project-other",
        ))
    assert source in secrets.values
    assert target not in secrets.values

    accepted = adapter.accept(_accept(lease.token))
    assert accepted.secret_ref == (
        f"plugin-secret://{target[0]}/{target[1]}/{target[2]}"
    )
    assert not hasattr(accepted, "value")
    assert source not in secrets.values
    assert secrets.values[target] == "oauth-access-secret"
    assert adapter.accept(_accept(lease.token)).secret_ref == accepted.secret_ref

    now["value"] = 1_301
    with pytest.raises(PermissionError, match="expired"):
        adapter.accept(_accept(lease.token))


@override_settings(USE_TZ=True, TIME_ZONE='Asia/Shanghai')
def test_secret_delegation_does_not_extend_naive_source_expiry():
    """朴素源期限不得被委托期限延长，签发即报错。"""
    secrets = _Secrets()
    source = (_SOURCE_PLUGIN_ID, "source-archive", "submission-1")
    secrets.values[source] = "oauth-access-secret"
    secrets.source_expiry = datetime(1970, 1, 1, 9, 30)
    adapter = SecretDelegationPortAdapter(
        secret_port=secrets,
        signing_key=b"security-test-secret-delegation-key",
        clock=lambda: 4_900,
    )

    with pytest.raises(ValueError, match="源 Secret"):
        adapter.issue(SecretDelegationIssueRequest(
            issuer_plugin_id=source[0],
            target_plugin_id=_TARGET_PLUGIN_ID,
            source_namespace=source[1],
            source_key=source[2],
            target_namespace="project-p1",
            target_key="workspace-snapshot-11111111-1111-1111-1111-111111111111",
            purpose="git-source-archive",
            expires_at=5_401,
        ))
