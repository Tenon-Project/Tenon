"""密钥认领端口的安全边界测试。

覆盖禁止重认领策略下的迟到请求、重认领策略的类型校验与过期位置拒绝、
无权限拒绝且不落数据、认领代次围栏对 ABA 删除的拦截，
以及伪造调用目标与超长明文在加密前即被拒绝。
"""
from __future__ import annotations

import json
from datetime import datetime, timezone
from types import SimpleNamespace

import pytest
from django.test import override_settings

from src.apps.plugin.core.invocation import InvocationContextManager, create_invocation_context
from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
from src.apps.plugin.models import Plugin, PluginSecret
from src.apps.plugin.ports.secrets import MAX_SECRET_VALUE_BYTES
from src.apps.user_manager.models import User


LOCMEM_CACHES = {
    "default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"},
}


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_gateway_no_reclaim_policy_prevents_late_reactivation():
    """显式关闭重认领后，撤销位置不能被迟到请求重新激活。"""
    from src.plugin_sdk.errors import PluginConflictError

    plugin_id = 'secret-no-reclaim-plugin'
    _create_plugin(plugin_id)
    gateway = _gateway(plugin_id, {'plugin.secret.write', 'plugin.secret.read'})
    with InvocationContextManager(_invocation(plugin_id, None)):
        first = gateway.call('secrets.claim', 'runtime', 'key', 'sample-value', 'claim-1', allow_reclaim=False)
        replay = gateway.call('secrets.claim', 'runtime', 'key', 'sample-value', 'claim-1', allow_reclaim=False)
        assert replay['claim_id'] == first['claim_id'] and replay['created'] is False
        gateway.call('secrets.delete_claim', 'runtime', 'key', 'claim-1', first['claim_id'], first['claim_generation'])
        with pytest.raises(PluginConflictError):
            gateway.call('secrets.claim', 'runtime', 'key', 'late-value', 'claim-2', allow_reclaim=False)
    secret = PluginSecret.objects.get(plugin__name=plugin_id, namespace='runtime', key='key')
    assert secret.revoked_at is not None and secret.claim_generation == first['claim_generation']


@pytest.mark.parametrize('policy', [0, 1, 'false', None, [], {}])
@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_gateway_rejects_non_boolean_reclaim_policy_before_mutation(policy):
    """重认领策略不接受真假值转换或未类型化参数。"""
    plugin_id = 'secret-reclaim-validation-plugin'
    _create_plugin(plugin_id)
    gateway = _gateway(plugin_id, {'plugin.secret.write'})
    with InvocationContextManager(_invocation(plugin_id, None)):
        with pytest.raises(TypeError, match='allow_reclaim'):
            gateway.call('secrets.claim', 'runtime', 'key', 'sample-value', 'claim-1', allow_reclaim=policy)
    assert not PluginSecret.objects.filter(plugin__name=plugin_id).exists()


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_gateway_no_reclaim_policy_rejects_expired_position():
    """过期认领与已撤销认领一样不能被禁止重用的请求覆盖。"""
    from datetime import timedelta
    from django.utils import timezone as django_timezone
    from src.plugin_sdk.errors import PluginConflictError

    plugin_id = 'secret-expired-no-reclaim-plugin'
    _create_plugin(plugin_id)
    gateway = _gateway(plugin_id, {'plugin.secret.write'})
    with InvocationContextManager(_invocation(plugin_id, None)):
        first = gateway.call('secrets.claim', 'runtime', 'key', 'sample-value', 'claim-1', allow_reclaim=False)
        PluginSecret.objects.filter(plugin__name=plugin_id).update(expires_at=django_timezone.now() - timedelta(seconds=1))
        with pytest.raises(PluginConflictError):
            gateway.call('secrets.claim', 'runtime', 'key', 'late-value', 'claim-2', allow_reclaim=False)
    secret = PluginSecret.objects.get(plugin__name=plugin_id, namespace='runtime', key='key')
    assert secret.claim_generation == first['claim_generation']
    assert secret.expires_at < django_timezone.now()


def _gateway(plugin_id: str, permissions: set[str]) -> PluginCapabilityGateway:
    """构造带指定权限集合的能力网关。

    Args:
        plugin_id: 网关绑定的插件 id。
        permissions: 该上下文被授予的权限集合。

    Returns:
        绑定了伪造宿主对象与权限上下文的能力网关。
    """
    context = SimpleNamespace(
        permissions=sorted(permissions),
        has_permission=lambda permission: permission in permissions,
    )
    return PluginCapabilityGateway(
        SimpleNamespace(plugin_id=plugin_id, context=context),
        {},
    )


def _create_plugin(plugin_id: str) -> None:
    """落库一条带密钥读写权限的插件记录。"""
    Plugin.objects.create(
        name=plugin_id,
        version="1.0.0",
        manifest={},
        directory_name=plugin_id,
        permissions=["plugin.secret.write", "plugin.secret.read"],
        approved_permissions=["plugin.secret.write", "plugin.secret.read"],
    )


def _invocation(plugin_id: str, actor_id: int | None, *, target_plugin_id: str | None = None):
    """构造系统侧发起的插件调用上下文。"""
    return create_invocation_context(
        caller_plugin_id="system",
        target_plugin_id=target_plugin_id or plugin_id,
        capability="plugin.worker",
        callable_name="secret-security-test",
        actor_user_id=actor_id,
        request_id=f"{plugin_id}-security-request",
    )


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_unprivileged_secret_claim_is_denied_audited_and_non_mutating():
    """无权限认领被拒绝并脱敏审计，不产生任何写入。"""
    from src.apps.audit.models import Audit

    plugin_id = "secret-security-denial-plugin"
    _create_plugin(plugin_id)
    actor = User.objects.create(
        userName="secret-security-denial-user",
        password="x",
        passwordSalt="secret-security-denial-salt",
    )
    value = "security-denial-secret-value"
    token = "security-denial-claim-token"
    # 用形似 token 的命名空间与键名，验证脱敏覆盖到标识本身。
    secret_like_namespace = "TokenLikeNamespace123"
    secret_like_key = "TokenLikeKey456"

    with InvocationContextManager(_invocation(plugin_id, actor.id)):
        with pytest.raises(PermissionError, match="缺少权限"):
            _gateway(plugin_id, set()).call(
                "secrets.claim",
                secret_like_namespace,
                secret_like_key,
                value,
                token,
            )

    assert PluginSecret.objects.filter(plugin__name=plugin_id).exists() is False
    audit = Audit.objects.get(action_id="plugin.secret.access")
    assert audit.user_id == actor.id
    assert audit.extension.payload["result"] == "failed"
    assert audit.extension.payload["failure_type"] == "PermissionError"
    rendered = json.dumps(
        {"content": audit.content, "payload": audit.extension.payload},
        ensure_ascii=False,
    )
    assert value not in rendered
    assert token not in rendered
    assert secret_like_namespace not in rendered
    assert secret_like_key not in rendered


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_claim_fencing_rejects_late_aba_delete_without_leaking_secret_material():
    """代次围栏拦截迟到的 ABA 删除，审计不泄漏明文与认领标识。"""
    from src.apps.audit.models import Audit

    plugin_id = "secret-security-fencing-plugin"
    _create_plugin(plugin_id)
    actor = User.objects.create(
        userName="secret-security-fencing-user",
        password="x",
        passwordSalt="secret-security-fencing-salt",
    )
    gateway = _gateway(plugin_id, {"plugin.secret.write", "plugin.secret.read"})
    first_value = "security-first-secret"
    replacement_value = "security-replacement-secret"
    first_token = "security-claim-1"
    replacement_token = "security-claim-2"
    expires_at = datetime(2099, 7, 17, 9, 0, tzinfo=timezone.utc)

    with InvocationContextManager(_invocation(plugin_id, actor.id)):
        first = gateway.call(
            "secrets.claim",
            "runtime",
            "CAPABILITY",
            first_value,
            first_token,
            expires_at=expires_at,
        )
        deleted = gateway.call(
            "secrets.delete_claim",
            "runtime",
            "CAPABILITY",
            first_token,
            first["claim_id"],
            first["claim_generation"],
        )
        replacement = gateway.call(
            "secrets.claim",
            "runtime",
            "CAPABILITY",
            replacement_value,
            replacement_token,
            expires_at=expires_at,
        )
        late_delete = gateway.call(
            "secrets.delete_claim",
            "runtime",
            "CAPABILITY",
            first_token,
            first["claim_id"],
            first["claim_generation"],
        )
        resolved = gateway.call("secrets.resolve", "runtime", "CAPABILITY")

    assert deleted == {"deleted": True, "replayed": False, "stale": False}
    assert replacement["claim_id"] == first["claim_id"]
    assert replacement["claim_generation"] == first["claim_generation"] + 1
    assert late_delete == {"deleted": False, "replayed": False, "stale": True}
    assert resolved.value == replacement_value
    rendered = json.dumps(
        [
            {"content": audit.content, "payload": audit.extension.payload}
            for audit in Audit.objects.filter(action_id="plugin.secret.access").order_by("id")
        ],
        ensure_ascii=False,
    )
    for sensitive in (first_value, replacement_value, first_token, replacement_token, first["claim_id"]):
        assert sensitive not in rendered


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_secret_gateway_rejects_forged_invocation_target_before_resolution():
    """调用上下文的目标插件不匹配时在解析前拒绝，审计不落最终用户。"""
    from src.apps.audit.models import Audit

    plugin_id = "secret-security-target-plugin"
    _create_plugin(plugin_id)
    actor = User.objects.create(
        userName="secret-security-target-user",
        password="x",
        passwordSalt="secret-security-target-salt",
    )

    with InvocationContextManager(
        _invocation(plugin_id, actor.id, target_plugin_id="forged-target-plugin")
    ):
        with pytest.raises(PermissionError, match="目标不匹配"):
            _gateway(plugin_id, {"plugin.secret.read"}).call(
                "secrets.resolve",
                "runtime",
                "CAPABILITY",
            )

    audit = Audit.objects.get(action_id="plugin.secret.access")
    assert audit.user_id is None
    assert audit.extension.payload["final_user_id"] is None
    assert audit.extension.payload["result"] == "failed"
    assert PluginSecret.objects.filter(plugin__name=plugin_id).exists() is False


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_oversized_secret_is_rejected_audited_before_encryption_or_mutation(monkeypatch):
    """超长明文在加密准备之前即被拒绝并审计。"""
    from src.apps.audit.models import Audit

    plugin_id = "secret-security-size-plugin"
    _create_plugin(plugin_id)
    actor = User.objects.create(
        userName="secret-security-size-user",
        password="x",
        passwordSalt="secret-security-size-salt",
    )

    def forbidden_prepare(*_args, **_kwargs):
        """一旦进入加密准备就断言失败，用于证明校验更早发生。"""
        raise AssertionError("oversized Secret reached encryption preparation")

    monkeypatch.setattr(
        "src.apps.plugin.core.port_adapters.SecretPortAdapter.prepare_write",
        forbidden_prepare,
    )
    with InvocationContextManager(_invocation(plugin_id, actor.id)):
        with pytest.raises(ValueError, match="UTF-8 bytes"):
            _gateway(plugin_id, {"plugin.secret.write"}).call(
                "secrets.claim",
                "runtime",
                "CAPABILITY",
                "x" * (MAX_SECRET_VALUE_BYTES + 1),
                "claim-1",
            )

    assert PluginSecret.objects.filter(plugin__name=plugin_id).exists() is False
    audit = Audit.objects.get(action_id="plugin.secret.access")
    assert audit.user_id == actor.id
    assert audit.extension.payload["result"] == "failed"
    assert audit.extension.payload["failure_type"] == "ValueError"
