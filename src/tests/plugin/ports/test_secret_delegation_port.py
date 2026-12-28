"""Secret 委托端口的迁移语义、租约校验与权限分离测试。"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import MagicMock
from datetime import datetime
from uuid import uuid4
from dataclasses import replace

import pytest
from django.test import override_settings

from src.apps.plugin.core.secret_delegation_adapter import SecretDelegationPortAdapter
from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
from src.apps.plugin.ports.secret_delegation import (
    SecretDelegationAcceptRequest,
    SecretDelegationIssueRequest,
)
from src.plugin_sdk.service import PluginService
from src.plugin_sdk.testing.fake_host import FakeHost

_SOURCE_PLUGIN_ID = "sample-source"
_TARGET_PLUGIN_ID = "sample-target"


class _MemorySecrets:
    """基于字典的内存 Secret 后端，覆盖存储、解析、描述、删除与认领。"""

    def __init__(self):
        """初始化值存储、元数据、删除记录与认领记录。"""
        self.values = {}
        self.metadata = {}
        self.deleted = []
        self.source_expiry = None
        self.claims = {}

    def store(self, request):
        """写入一条 Secret 并返回不含明文的引用信息。"""
        key = (request.plugin_id, request.namespace, request.key)
        self.values[key] = request.value
        self.metadata[key] = dict(request.metadata)
        return SimpleNamespace(
            plugin_id=request.plugin_id,
            namespace=request.namespace,
            key=request.key,
            secret_ref=(
                f"plugin-secret://{request.plugin_id}/"
                f"{request.namespace}/{request.key}"
            ),
            key_version=1,
            masked_value="***ENCRYPTED***",
            metadata=dict(request.metadata),
            expires_at=request.expires_at,
            revoked=False,
        )

    def resolve(self, request):
        """按三元组键解析出 Secret 明文值，缺失时抛 KeyError。"""
        key = (request.plugin_id, request.namespace, request.key)
        if key not in self.values:
            raise KeyError("secret not found")
        return SimpleNamespace(
            plugin_id=request.plugin_id,
            namespace=request.namespace,
            key=request.key,
            secret_ref=(
                f"plugin-secret://{request.plugin_id}/"
                f"{request.namespace}/{request.key}"
            ),
            value=self.values[key],
            key_version=1,
        )

    def describe(self, request):
        """返回 Secret 的脱敏描述信息；已认领的键回显认领引用。"""
        key = (request.plugin_id, request.namespace, request.key)
        if key not in self.values:
            raise KeyError("secret not found")
        if key in self.claims:
            return self.claims[key].reference
        return SimpleNamespace(
            plugin_id=request.plugin_id,
            namespace=request.namespace,
            key=request.key,
            secret_ref=(
                f"plugin-secret://{request.plugin_id}/"
                f"{request.namespace}/{request.key}"
            ),
            key_version=1,
            masked_value="***ENCRYPTED***",
            metadata=dict(self.metadata.get(key, {})),
            expires_at=self.source_expiry,
            revoked=False,
        )

    def delete(self, request):
        """删除指定 Secret 并返回是否确实删掉了值。"""
        key = (request.plugin_id, request.namespace, request.key)
        self.deleted.append(key)
        self.metadata.pop(key, None)
        return self.values.pop(key, None) is not None

    def claim(self, request):
        """认领一个目标键：同 token 同内容视为幂等重放，否则判冲突。"""
        from src.apps.plugin.ports.secrets import SecretClaimReference, SecretReference
        from src.plugin_sdk.errors import PluginConflictError

        identity = (request.plugin_id, request.namespace, request.key)
        existing = self.claims.get(identity)
        if existing is not None:
            if existing.claim_token != request.claim_token or self.values[identity] != request.value or dict(existing.reference.metadata) != dict(request.metadata) or existing.reference.expires_at != request.expires_at:
                raise PluginConflictError('claim conflict')
            return replace(existing, created=False)
        if identity in self.values:
            raise PluginConflictError('target exists')
        self.values[identity] = request.value
        self.metadata[identity] = dict(request.metadata)
        reference = SecretReference(plugin_id=request.plugin_id, namespace=request.namespace, key=request.key,
            secret_ref=f'plugin-secret://{request.plugin_id}/{request.namespace}/{request.key}', key_version=1,
            masked_value='***', metadata=request.metadata, expires_at=request.expires_at)
        result = SecretClaimReference(reference, request.claim_token, str(uuid4()), 1, True)
        self.claims[identity] = result
        return result

    def claim_from(self, request, source):
        """保留内存夹具的源读取与固定期限语义。"""
        description = self.describe(source)
        if description.expires_at is not None and request.expires_at > description.expires_at:
            raise PermissionError('secret_delegation_source_expiry_changed')
        return self.claim(replace(request, value=self.resolve(source).value))


def _issue_request(**changes):
    """构造一份字段合法的 Secret 委托签发申请，可通过关键字参数覆盖默认值。"""
    values = {
        "issuer_plugin_id": _SOURCE_PLUGIN_ID,
        "target_plugin_id": _TARGET_PLUGIN_ID,
        "source_namespace": "source-archive",
        "source_key": "submission-1",
        "target_namespace": "project-p1",
        "target_key": "snapshot-1",
        "purpose": "git-source-archive",
        "expires_at": 1_500,
    }
    values.update(changes)
    return SecretDelegationIssueRequest(**values)


def test_secret_delegation_moves_secret_without_returning_plaintext_and_replays_idempotently():
    """验证委托迁移只返回引用不返回明文，源 Secret 被删除且重放幂等。"""
    secrets = _MemorySecrets()
    secrets.values[(_SOURCE_PLUGIN_ID, "source-archive", "submission-1")] = (
        '{"username":"sm-u-7","password":"oauth-access"}'
    )
    adapter = SecretDelegationPortAdapter(
        secret_port=secrets,
        signing_key=b"test-secret-delegation-signing-key",
        clock=lambda: 1_000,
    )

    lease = adapter.issue(_issue_request())
    accepted = adapter.accept(
        SecretDelegationAcceptRequest(
            target_plugin_id=_TARGET_PLUGIN_ID,
            token=lease.token,
            expected_target_namespace="project-p1",
            expected_target_key="snapshot-1",
            expected_purpose="git-source-archive",
        )
    )

    assert accepted.secret_ref == (
        f"plugin-secret://{_TARGET_PLUGIN_ID}/project-p1/snapshot-1"
    )
    assert not hasattr(accepted, "value")
    assert (
        _SOURCE_PLUGIN_ID,
        "source-archive",
        "submission-1",
    ) in secrets.deleted
    assert secrets.values[(_TARGET_PLUGIN_ID, "project-p1", "snapshot-1")].endswith(
        '"oauth-access"}'
    )

    replayed = adapter.accept(
        SecretDelegationAcceptRequest(
            target_plugin_id=_TARGET_PLUGIN_ID,
            token=lease.token,
            expected_target_namespace="project-p1",
            expected_target_key="snapshot-1",
            expected_purpose="git-source-archive",
        )
    )
    assert replayed.secret_ref == accepted.secret_ref


def test_secret_delegation_rejects_wrong_target_expiry_and_excessive_ttl():
    """验证接收方不匹配、租约过期与超出 TTL 上限的签发均被拒绝。"""
    secrets = _MemorySecrets()
    secrets.values[(_SOURCE_PLUGIN_ID, "source-archive", "submission-1")] = "token"
    now = {"value": 1_000}
    adapter = SecretDelegationPortAdapter(
        secret_port=secrets,
        signing_key=b"test-secret-delegation-signing-key",
        clock=lambda: now["value"],
    )
    lease = adapter.issue(_issue_request())

    with pytest.raises(PermissionError, match="target"):
        adapter.accept(
            SecretDelegationAcceptRequest(
                target_plugin_id="other-plugin",
                token=lease.token,
                expected_target_namespace="project-p1",
                expected_target_key="snapshot-1",
                expected_purpose="git-source-archive",
            )
        )
    now["value"] = 1_501
    with pytest.raises(PermissionError, match="expired"):
        adapter.accept(
            SecretDelegationAcceptRequest(
                target_plugin_id=_TARGET_PLUGIN_ID,
                token=lease.token,
                expected_target_namespace="project-p1",
                expected_target_key="snapshot-1",
                expected_purpose="git-source-archive",
            )
        )
    with pytest.raises(ValueError, match="600"):
        adapter.issue(_issue_request(expires_at=2_102))


def test_retained_delegation_uses_a_fenced_claim_and_can_be_replayed_without_consuming_source(monkeypatch):
    """验证保留源模式使用带栅栏的认领，重放不消耗源 Secret 且不泄露凭据。"""
    from src.plugin_sdk.service import SecretDelegationAcceptance

    secrets = _MemorySecrets()
    source = (_SOURCE_PLUGIN_ID, 'source-archive', 'submission-1')
    secrets.values[source] = 'persistent-test-secret'
    adapter = SecretDelegationPortAdapter(secret_port=secrets, signing_key=b'retained-delegation-test-signing-key', clock=lambda: 1_000)
    lease = adapter.issue(_issue_request(retain_source=True))
    request = SecretDelegationAcceptRequest(_TARGET_PLUGIN_ID, lease.token, 'project-p1', 'snapshot-1', 'git-source-archive')
    first = adapter.accept(request)
    second = adapter.accept(request)
    assert first.created and not second.created
    assert (first.claim_id, first.claim_generation) == (second.claim_id, second.claim_generation)
    assert secrets.values[source] == 'persistent-test-secret' and secrets.deleted == []
    target = PluginService(_TARGET_PLUGIN_ID)
    target.set_context(FakeHost(plugin_id=_TARGET_PLUGIN_ID).grant('plugin.secret.delegation.accept').context())
    monkeypatch.setattr(target, '_call_host_capability', lambda *_args: first)
    accepted = target.host_accept_secret_delegation(lease.token, expected_target_namespace='project-p1',
        expected_target_key='snapshot-1', expected_purpose='git-source-archive')
    assert type(accepted) is SecretDelegationAcceptance
    assert accepted.claim_id == first.claim_id and accepted.claim_token == first.claim_token
    assert 'persistent-test-secret' not in repr(accepted)
    assert accepted.claim_token not in repr(accepted)


@pytest.mark.parametrize('value', ['true', 'false', 1, 0, None])
def test_retained_source_mode_requires_an_explicit_boolean(value):
    """验证保留源模式只接受显式布尔值，字符串与数字均被拒绝。"""
    with pytest.raises(ValueError):
        _issue_request(retain_source=value)


@pytest.mark.parametrize('value', ['true', 'false', 1, 0, None])
def test_claim_reactivation_policy_requires_a_boolean(value):
    """验证认领重激活策略只接受显式布尔值。"""
    from src.apps.plugin.ports.secrets import SecretClaimRequest

    with pytest.raises(TypeError):
        SecretClaimRequest(plugin_id=_TARGET_PLUGIN_ID, namespace='consumer', key='job-1',
            value='sample', claim_token='claim-sample', allow_reclaim=value)


@override_settings(USE_TZ=True, TIME_ZONE='Asia/Shanghai')
def test_secret_delegation_interprets_naive_source_expiry_in_project_default_timezone():
    """验证无时区的源 Secret 过期时间按项目默认时区解释。"""
    secrets = _MemorySecrets()
    secrets.values[(_SOURCE_PLUGIN_ID, "source-archive", "submission-1")] = "token"
    secrets.source_expiry = datetime(1970, 1, 1, 9, 30)
    adapter = SecretDelegationPortAdapter(
        secret_port=secrets,
        signing_key=b"test-secret-delegation-signing-key",
        clock=lambda: 4_900,
    )

    with pytest.raises(ValueError, match="源 Secret"):
        adapter.issue(_issue_request(expires_at=5_401))


def test_plugin_service_secret_delegation_wrappers_use_distinct_permissions():
    """验证签发与接收由不同权限分别门控，接收结果只暴露目标插件的引用。"""
    issuer_host = FakeHost(plugin_id=_SOURCE_PLUGIN_ID).grant(
        "plugin.secret.delegate"
    )
    issuer = PluginService(_SOURCE_PLUGIN_ID)
    issuer.set_context(issuer_host.context())
    lease = issuer.host_issue_secret_delegation(
        target_plugin_id=_TARGET_PLUGIN_ID,
        source_namespace="source-archive",
        source_key="submission-1",
        target_namespace="project-p1",
        target_key="snapshot-1",
        purpose="git-source-archive",
        expires_at=issuer_host.gateway.fixed_time + 300,
    )
    assert lease["target_plugin_id"] == _TARGET_PLUGIN_ID
    assert issuer_host.gateway.calls[-1][0] == "secret_delegation.issue"

    target_host = FakeHost(plugin_id=_TARGET_PLUGIN_ID).grant(
        "plugin.secret.delegation.accept"
    )
    target = PluginService(_TARGET_PLUGIN_ID)
    target.set_context(target_host.context())
    accepted = target.host_accept_secret_delegation(
        lease["token"],
        expected_target_namespace="project-p1",
        expected_target_key="snapshot-1",
        expected_purpose="git-source-archive",
    )
    assert accepted.secret_ref.startswith(
        f"plugin-secret://{_TARGET_PLUGIN_ID}/"
    )
    assert target_host.gateway.calls[-1][0] == "secret_delegation.accept"


def test_runtime_gateway_binds_secret_delegation_to_current_plugin():
    """验证运行时网关把委托操作绑定到当前插件身份，伪造签发方被拒绝。"""
    permissions = {
        "plugin.secret.delegate",
        "plugin.secret.delegation.accept",
    }
    context = SimpleNamespace(
        permissions=permissions,
        capability_set=None,
        has_permission=lambda permission: permission in permissions,
    )
    plugin = SimpleNamespace(plugin_id=_SOURCE_PLUGIN_ID, context=context)
    gateway = PluginCapabilityGateway(plugin, {})
    adapter = MagicMock()
    adapter.issue.return_value = {"token": "signed"}
    adapter.accept.return_value = {"secret_ref": "plugin-secret://x/y/z"}
    gateway._secret_delegation_port_instance = adapter

    assert gateway.call("secret_delegation.issue", _issue_request()) == {
        "token": "signed"
    }
    forged = _issue_request(issuer_plugin_id="other-plugin")
    with pytest.raises(PermissionError, match="issuer"):
        gateway.call("secret_delegation.issue", forged)

    target_plugin = SimpleNamespace(
        plugin_id=_TARGET_PLUGIN_ID,
        context=context,
    )
    target_gateway = PluginCapabilityGateway(target_plugin, {})
    target_gateway._secret_delegation_port_instance = adapter
    request = SecretDelegationAcceptRequest(
        target_plugin_id=_TARGET_PLUGIN_ID,
        token="signed",
        expected_target_namespace="project-p1",
        expected_target_key="snapshot-1",
        expected_purpose="git-source-archive",
    )
    assert target_gateway.call("secret_delegation.accept", request) == {
        "secret_ref": "plugin-secret://x/y/z"
    }
