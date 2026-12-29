"""Secret 端口与网关测试：加密存储、按需解析、认领/比较删除的 ABA 安全、
预处理围栏、审计脱敏与事务边界。
"""
from __future__ import annotations

import hashlib
import json
import logging
import time
from dataclasses import FrozenInstanceError
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
from uuid import UUID
from zoneinfo import ZoneInfo

import pytest
from django.test import override_settings

from src.apps.plugin.core.port_adapters import SecretPortAdapter
from src.apps.plugin.ports.secrets import (
    MAX_SECRET_VALUE_BYTES,
    SecretClaimRequest,
    SecretCompareDeleteRequest,
    SecretDeleteRequest,
    SecretLookupRequest,
    SecretReference,
    SecretResolveResult,
    SecretWriteRequest,
)
from src.plugin_sdk.context import PluginContext
from src.plugin_sdk.errors import PluginConflictError, PluginRateLimitError


LOCMEM_CACHES = {
    "default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"},
}


class _RecordingGateway:
    """记录全部调用的测试网关桩。"""

    def __init__(self):
        """初始化调用记录与插件目录属性。"""
        self.calls = []
        # 与真实网关契约一致：SdkPluginContext 直接读取该属性。
        self.plugin_dir = ""

    def call(self, operation, *args, **kwargs):
        """记录操作调用并回显参数。"""
        self.calls.append((operation, args, kwargs))
        return {"operation": operation, "args": args, "kwargs": kwargs}


@pytest.mark.parametrize('allow_reclaim', [False, True])
def test_sdk_service_and_context_forward_explicit_claim_reactivation_policy(allow_reclaim: bool) -> None:
    """两种公开 SDK 入口完整传递严格重认领选项。"""
    from src.plugin_sdk.service import PluginService

    gateway = _RecordingGateway()
    context = PluginContext('sample-plugin', gateway)
    service = SimpleNamespace(ctx=context, _require_permission=lambda permission: None)
    result = PluginService.host_claim_secret(service, 'runtime', 'key', 'sample', 'claim-1',
        allow_reclaim=allow_reclaim)
    assert result['kwargs']['allow_reclaim'] is allow_reclaim
    assert gateway.calls == [('secrets.claim', ('runtime', 'key', 'sample', 'claim-1'),
        {'metadata': {}, 'expires_at': None, 'allow_reclaim': allow_reclaim})]


def test_secret_request_rejects_invalid_inputs():
    """Secret 请求 DTO 拒绝非法插件、命名空间、键、值与令牌输入。"""
    with pytest.raises(ValueError):
        SecretWriteRequest(plugin_id="", namespace="runtime", key="TOKEN", value="secret")
    with pytest.raises(ValueError):
        SecretWriteRequest(plugin_id="sample-plugin", namespace="../runtime", key="TOKEN", value="secret")
    with pytest.raises(ValueError):
        SecretWriteRequest(plugin_id="sample-plugin", namespace="runtime", key="BAD KEY", value="secret")
    with pytest.raises(ValueError):
        SecretWriteRequest(plugin_id="sample-plugin", namespace="runtime", key="TOKEN", value="")
    with pytest.raises(ValueError):
        SecretClaimRequest(
            plugin_id="sample-plugin",
            namespace="runtime",
            key="TOKEN",
            value="secret",
            claim_token="",
        )
    with pytest.raises(ValueError):
        SecretCompareDeleteRequest(
            plugin_id="sample-plugin",
            namespace="runtime",
            key="TOKEN",
            claim_token="bad token",
        )
    with pytest.raises(ValueError):
        SecretClaimRequest(
            plugin_id="sample-plugin",
            namespace="runtime",
            key="TOKEN",
            value="secret",
            claim_token=" claim-1 ",
        )
    with pytest.raises(ValueError):
        SecretClaimRequest(
            plugin_id="sample-plugin",
            namespace="runtime",
            key="TOKEN",
            value="secret",
            claim_token="claim-1",
            metadata={"scopes": ("read", "write")},
        )
    with pytest.raises(ValueError):
        SecretClaimRequest(
            plugin_id="sample-plugin",
            namespace="runtime",
            key="TOKEN",
            value="secret",
            claim_token="claim-1",
            actor_id=True,
        )


def test_secret_dtos_are_frozen_and_reject_forged_result_fields():
    """Secret DTO 不可变且拒绝伪造的结果字段注入。"""
    request = SecretWriteRequest(
        plugin_id="sample-plugin",
        namespace="runtime",
        key="TOKEN",
        value="secret",
        metadata={"purpose": "test"},
    )

    with pytest.raises(FrozenInstanceError):
        request.key = "OTHER"
    with pytest.raises(TypeError):
        request.metadata["purpose"] = "forged"
    with pytest.raises(TypeError):
        SecretWriteRequest(
            plugin_id="sample-plugin",
            namespace="runtime",
            key="TOKEN",
            value="secret",
            expires_at="2099-01-01T00:00:00Z",
        )
    with pytest.raises(ValueError, match="UTF-8 bytes"):
        SecretClaimRequest(
            plugin_id="sample-plugin",
            namespace="runtime",
            key="TOKEN",
            value="x" * (MAX_SECRET_VALUE_BYTES + 1),
            claim_token="claim-1",
        )
    with pytest.raises(ValueError, match="secret_ref"):
        SecretReference(
            plugin_id="sample-plugin",
            namespace="runtime",
            key="TOKEN",
            secret_ref="plugin-secret://other/runtime/TOKEN",
            key_version=1,
            masked_value="***ENCRYPTED***",
        )
    with pytest.raises(ValueError, match="generation zero"):
        SecretResolveResult(
            plugin_id="sample-plugin",
            namespace="runtime",
            key="TOKEN",
            secret_ref="plugin-secret://sample-plugin/runtime/TOKEN",
            value="secret",
            key_version=1,
            claim_id="00000000-0000-0000-0000-000000000001",
            claim_generation=1,
        )

    claim = SecretClaimRequest(
        plugin_id="sample-plugin",
        namespace="runtime",
        key="TOKEN",
        value="repr-secret-value",
        claim_token="repr-claim-token",
    )
    resolved = SecretResolveResult(
        plugin_id="sample-plugin",
        namespace="runtime",
        key="TOKEN",
        secret_ref="plugin-secret://sample-plugin/runtime/TOKEN",
        value="repr-secret-value",
        key_version=1,
        claim_token="repr-claim-token",
        claim_id="00000000-0000-0000-0000-000000000001",
        claim_generation=1,
    )
    rendered = repr((claim, resolved))
    assert "repr-secret-value" not in rendered
    assert "repr-claim-token" not in rendered
    assert "00000000-0000-0000-0000-000000000001" not in rendered


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_secret_port_stores_encrypted_value_and_only_resolves_on_demand():
    """密钥加密落库，仅在按需解析时解密并记录使用时间。"""
    from src.apps.plugin.models import Plugin, PluginSecret
    from src.apps.user_manager.models import User

    actor = User.objects.create(
        userName="secret-owner",
        password="x",
        passwordSalt="secret-owner-salt",
    )
    Plugin.objects.create(
        name="sample-plugin",
        version="1.0.0",
        manifest={},
        directory_name="sample-plugin",
        permissions=["plugin.secret.write", "plugin.secret.read"],
        approved_permissions=["plugin.secret.write", "plugin.secret.read"],
    )

    adapter = SecretPortAdapter()
    reference = adapter.store(SecretWriteRequest(
        plugin_id="sample-plugin",
        namespace="project-1",
        key="HF_TOKEN",
        value="hf_super_secret_token",
        metadata={"project_id": "project-1"},
        actor_id=actor.id,
    ))

    assert reference.secret_ref == "plugin-secret://sample-plugin/project-1/HF_TOKEN"
    assert reference.masked_value != "hf_super_secret_token"
    assert not hasattr(reference, "value")

    row = PluginSecret.objects.get(plugin__name="sample-plugin", namespace="project-1", key="HF_TOKEN")
    assert row.encrypted_value != "hf_super_secret_token"
    assert row.created_by_id == actor.id
    assert row.updated_by_id == actor.id

    described = adapter.describe(SecretLookupRequest(
        plugin_id="sample-plugin",
        namespace="project-1",
        key="HF_TOKEN",
    ))
    assert described.masked_value == "***ENCRYPTED***"
    assert not hasattr(described, "value")

    resolved = adapter.resolve(SecretLookupRequest(
        plugin_id="sample-plugin",
        namespace="project-1",
        key="HF_TOKEN",
    ))
    assert resolved.value == "hf_super_secret_token"
    row.refresh_from_db()
    assert row.last_used_at is not None


@pytest.mark.django_db(transaction=True)
def test_secret_port_describe_normalizes_missing_secret_to_key_error():
    """描述不存在的密钥归一化为 KeyError。"""
    adapter = SecretPortAdapter()

    with pytest.raises(KeyError, match="secret not found"):
        adapter.describe(SecretLookupRequest(
            plugin_id="missing-secret-plugin",
            namespace="runtime",
            key="TOKEN",
        ))


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_secret_port_rejects_resolve_when_usage_timestamp_hits_transient_sqlite_lock(monkeypatch):
    """使用时间戳更新遇瞬时数据库锁时整体回滚，不留下半成品状态。"""
    from django.db import OperationalError, connection, transaction
    from django.db.models.query import QuerySet
    from src.apps.plugin.models import Plugin, PluginSecret

    Plugin.objects.create(
        name="locked-secret-plugin",
        version="1.0.0",
        manifest={},
        directory_name="locked-secret-plugin",
        permissions=["plugin.secret.write", "plugin.secret.read"],
        approved_permissions=["plugin.secret.write", "plugin.secret.read"],
    )
    adapter = SecretPortAdapter()
    claim = adapter.claim(SecretClaimRequest(
        plugin_id="locked-secret-plugin",
        namespace="runtime",
        key="CAPABILITY",
        value="locked-secret-value",
        claim_token="locked-secret-claim",
    ))
    lookup = SecretLookupRequest(
        plugin_id="locked-secret-plugin",
        namespace="runtime",
        key="CAPABILITY",
    )
    original_update = QuerySet.update

    def fail_usage_update(queryset, **fields):
        """模拟 last_used_at 更新遭遇 SQLite 锁并置事务回滚。"""
        if "last_used_at" in fields:
            connection.set_rollback(True)
            raise OperationalError("database is locked")
        return original_update(queryset, **fields)

    monkeypatch.setattr(QuerySet, "update", fail_usage_update)

    with transaction.atomic():
        with pytest.raises(OperationalError, match="database is locked"):
            adapter.resolve(lookup)
        assert PluginSecret.objects.filter(pk=claim.claim_id).exists()

    assert PluginSecret.objects.get(pk=claim.claim_id).last_used_at is None


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_secret_port_preserves_aware_expiry_with_timezone_support():
    """带时区的到期时间原样持久化。"""
    from src.apps.plugin.models import Plugin, PluginSecret

    Plugin.objects.create(
        name="expiring-plugin",
        version="1.0.0",
        manifest={},
        directory_name="expiring-plugin",
        permissions=["plugin.secret.write"],
        approved_permissions=["plugin.secret.write"],
    )
    expires_at = datetime(2026, 7, 14, 9, 0, tzinfo=timezone.utc)

    SecretPortAdapter().store(SecretWriteRequest(
        plugin_id="expiring-plugin",
        namespace="runtime",
        key="CAPABILITY",
        value="short-lived-secret",
        expires_at=expires_at,
    ))

    row = PluginSecret.objects.get(
        plugin__name="expiring-plugin",
        namespace="runtime",
        key="CAPABILITY",
    )
    assert row.expires_at == expires_at


@pytest.mark.django_db(transaction=True)
@override_settings(USE_TZ=True, TIME_ZONE="Asia/Shanghai", CACHES=LOCMEM_CACHES)
def test_secret_port_interprets_naive_expiry_in_project_default_timezone():
    """无时区到期时间按项目默认时区（Asia/Shanghai）解释。"""
    from src.apps.plugin.models import Plugin, PluginSecret

    Plugin.objects.create(
        name="naive-expiry-plugin",
        version="1.0.0",
        manifest={},
        directory_name="naive-expiry-plugin",
        permissions=["plugin.secret.write"],
        approved_permissions=["plugin.secret.write"],
    )
    expires_at = datetime(2026, 7, 14, 9, 0)

    SecretPortAdapter().store(SecretWriteRequest(
        plugin_id="naive-expiry-plugin",
        namespace="runtime",
        key="CAPABILITY",
        value="short-lived-secret",
        expires_at=expires_at,
    ))

    row = PluginSecret.objects.get(
        plugin__name="naive-expiry-plugin",
        namespace="runtime",
        key="CAPABILITY",
    )
    assert row.expires_at == datetime(2026, 7, 14, 9, 0, tzinfo=ZoneInfo('Asia/Shanghai'))


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_secret_port_delete_revokes_resolution():
    """删除密钥后解析立即失效。"""
    from src.apps.plugin.models import Plugin
    from src.apps.user_manager.models import User

    actor = User.objects.create(
        userName="secret-revoker",
        password="x",
        passwordSalt="secret-revoker-salt",
    )
    Plugin.objects.create(
        name="sample-plugin",
        version="1.0.0",
        manifest={},
        directory_name="sample-plugin",
        permissions=["plugin.secret.write", "plugin.secret.read"],
        approved_permissions=["plugin.secret.write", "plugin.secret.read"],
    )

    adapter = SecretPortAdapter()
    adapter.store(SecretWriteRequest(
        plugin_id="sample-plugin",
        namespace="project-1",
        key="S3_SECRET",
        value="s3-secret",
    ))

    assert adapter.delete(SecretDeleteRequest(
        plugin_id="sample-plugin",
        namespace="project-1",
        key="S3_SECRET",
        actor_id=actor.id,
    )) is True

    with pytest.raises(KeyError):
        adapter.resolve(SecretLookupRequest(
            plugin_id="sample-plugin",
            namespace="project-1",
            key="S3_SECRET",
        ))


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_secret_port_claim_replay_conflict_and_compare_delete_are_aba_safe():
    """认领重放、冲突与比较删除在 ABA 场景下保持幂等与代次安全。"""
    from src.apps.plugin.models import Plugin, PluginSecret

    Plugin.objects.create(
        name="claim-plugin",
        version="1.0.0",
        manifest={},
        directory_name="claim-plugin",
        permissions=["plugin.secret.write", "plugin.secret.read"],
        approved_permissions=["plugin.secret.write", "plugin.secret.read"],
    )
    adapter = SecretPortAdapter()
    expires_at = datetime(2099, 7, 17, 9, 0, tzinfo=timezone.utc)
    request = SecretClaimRequest(
        plugin_id="claim-plugin",
        namespace="gang-job-1",
        key="RENDEZVOUS_SECRET",
        value="rendezvous-super-secret",
        claim_token="lease-generation-1",
        metadata={"owner_job_id": "job-1"},
        expires_at=expires_at,
    )

    first = adapter.claim(request)
    replay = adapter.claim(request)

    assert first.created is True
    assert replay.created is False
    assert first.claim_token == replay.claim_token == "lease-generation-1"
    assert first.claim_id == replay.claim_id == str(UUID(first.claim_id))
    assert first.claim_generation == replay.claim_generation == 1
    assert first.reference.secret_ref == (
        "plugin-secret://claim-plugin/gang-job-1/RENDEZVOUS_SECRET"
    )
    row = PluginSecret.objects.get(
        plugin__name="claim-plugin",
        namespace="gang-job-1",
        key="RENDEZVOUS_SECRET",
    )
    assert row.encrypted_value != request.value
    assert row.claim_token == request.claim_token
    assert len(row.value_fingerprint) == 64
    assert row.value_fingerprint != hashlib.sha256(request.value.encode("utf-8")).hexdigest()
    assert row.expires_at == expires_at

    for conflicting_request in (
        SecretClaimRequest(
            plugin_id=request.plugin_id,
            namespace=request.namespace,
            key=request.key,
            value=request.value,
            claim_token="lease-generation-2",
            metadata=request.metadata,
            expires_at=request.expires_at,
        ),
        SecretClaimRequest(
            plugin_id=request.plugin_id,
            namespace=request.namespace,
            key=request.key,
            value="different-secret",
            claim_token=request.claim_token,
            metadata=request.metadata,
            expires_at=request.expires_at,
        ),
    ):
        with pytest.raises(PluginConflictError, match="不同事实"):
            adapter.claim(conflicting_request)

    with pytest.raises(PluginConflictError, match="legacy store"):
        adapter.store(SecretWriteRequest(
            plugin_id=request.plugin_id,
            namespace=request.namespace,
            key=request.key,
            value="legacy-overwrite",
        ))
    assert adapter.delete(SecretDeleteRequest(
        plugin_id=request.plugin_id,
        namespace=request.namespace,
        key=request.key,
    )) is False

    stale = adapter.delete_claim(SecretCompareDeleteRequest(
        plugin_id=request.plugin_id,
        namespace=request.namespace,
        key=request.key,
        claim_token="lease-generation-2",
        claim_id=first.claim_id,
        claim_generation=first.claim_generation,
    ))
    assert (stale.deleted, stale.replayed, stale.stale) == (False, False, True)
    row.refresh_from_db()
    assert row.revoked_at is None

    deleted = adapter.delete_claim(SecretCompareDeleteRequest(
        plugin_id=request.plugin_id,
        namespace=request.namespace,
        key=request.key,
        claim_token=request.claim_token,
        claim_id=first.claim_id,
        claim_generation=first.claim_generation,
    ))
    replayed_delete = adapter.delete_claim(SecretCompareDeleteRequest(
        plugin_id=request.plugin_id,
        namespace=request.namespace,
        key=request.key,
        claim_token=request.claim_token,
        claim_id=first.claim_id,
        claim_generation=first.claim_generation,
    ))
    assert (deleted.deleted, deleted.replayed, deleted.stale) == (True, False, False)
    assert (
        replayed_delete.deleted,
        replayed_delete.replayed,
        replayed_delete.stale,
    ) == (False, True, False)
    with pytest.raises(KeyError, match="not found"):
        adapter.resolve(SecretLookupRequest(
            plugin_id=request.plugin_id,
            namespace=request.namespace,
            key=request.key,
        ))
    replacement_request = SecretClaimRequest(
        plugin_id=request.plugin_id,
        namespace=request.namespace,
        key=request.key,
        value="next-generation-secret",
        claim_token="lease-generation-2",
        metadata={"owner_job_id": "job-2"},
        expires_at=request.expires_at,
    )
    replacement = adapter.claim(replacement_request)
    late_old_delete = adapter.delete_claim(SecretCompareDeleteRequest(
        plugin_id=request.plugin_id,
        namespace=request.namespace,
        key=request.key,
        claim_token=request.claim_token,
        claim_id=first.claim_id,
        claim_generation=first.claim_generation,
    ))

    assert replacement.created is True
    assert replacement.claim_id == first.claim_id
    assert replacement.claim_generation == 2
    assert (late_old_delete.deleted, late_old_delete.replayed, late_old_delete.stale) == (
        False,
        False,
        True,
    )
    assert adapter.resolve(SecretLookupRequest(
        plugin_id=request.plugin_id,
        namespace=request.namespace,
        key=request.key,
    )).value == "next-generation-secret"
    with pytest.raises(PluginConflictError, match="不同事实"):
        adapter.claim(request)

    adapter.delete_claim(SecretCompareDeleteRequest(
        plugin_id=request.plugin_id,
        namespace=request.namespace,
        key=request.key,
        claim_token=replacement.claim_token,
        claim_id=replacement.claim_id,
        claim_generation=replacement.claim_generation,
    ))
    third = adapter.claim(SecretClaimRequest(
        plugin_id=request.plugin_id,
        namespace=request.namespace,
        key=request.key,
        value="third-generation-secret",
        claim_token=request.claim_token,
        metadata={"owner_job_id": "job-3"},
        expires_at=request.expires_at,
    ))
    first_generation_late_delete = adapter.delete_claim(SecretCompareDeleteRequest(
        plugin_id=request.plugin_id,
        namespace=request.namespace,
        key=request.key,
        claim_token=request.claim_token,
        claim_id=first.claim_id,
        claim_generation=first.claim_generation,
    ))

    assert third.claim_id == first.claim_id
    assert third.claim_generation == 3
    assert (
        first_generation_late_delete.deleted,
        first_generation_late_delete.replayed,
        first_generation_late_delete.stale,
    ) == (False, False, True)
    assert adapter.resolve(SecretLookupRequest(
        plugin_id=request.plugin_id,
        namespace=request.namespace,
        key=request.key,
    )).value == "third-generation-secret"


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_secret_port_claim_id_fences_plugin_delete_and_reinstall():
    """插件删除重装后，旧 claim_id 的比较删除被判定为过期。"""
    from src.apps.plugin.models import Plugin

    def create_plugin():
        """创建认领测试所需的插件实例。"""
        return Plugin.objects.create(
            name="reinstalled-claim-plugin",
            version="1.0.0",
            manifest={},
            directory_name="reinstalled-claim-plugin",
            permissions=["plugin.secret.write", "plugin.secret.read"],
            approved_permissions=["plugin.secret.write", "plugin.secret.read"],
        )

    create_plugin()
    adapter = SecretPortAdapter()
    request = SecretClaimRequest(
        plugin_id="reinstalled-claim-plugin",
        namespace="runtime",
        key="CAPABILITY",
        value="same-secret",
        claim_token="same-token",
        expires_at=datetime(2099, 7, 17, 9, 0, tzinfo=timezone.utc),
    )
    first = adapter.claim(request)
    Plugin.objects.get(name="reinstalled-claim-plugin").delete()
    create_plugin()
    replacement = adapter.claim(request)

    late = adapter.delete_claim(SecretCompareDeleteRequest(
        plugin_id=request.plugin_id,
        namespace=request.namespace,
        key=request.key,
        claim_token=first.claim_token,
        claim_id=first.claim_id,
        claim_generation=first.claim_generation,
    ))

    assert first.claim_generation == replacement.claim_generation == 1
    assert first.claim_id != replacement.claim_id
    assert (late.deleted, late.replayed, late.stale) == (False, False, True)
    assert adapter.resolve(SecretLookupRequest(
        plugin_id=request.plugin_id,
        namespace=request.namespace,
        key=request.key,
    )).value == "same-secret"


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_prepared_secret_write_is_fenced_across_plugin_reinstall():
    """插件重装后，预处理写入因插件实例不匹配被围栏拒绝。"""
    from src.apps.plugin.models import Plugin, PluginSecret

    def create_plugin():
        """创建预处理测试所需的插件实例。"""
        return Plugin.objects.create(
            name="prepared-reinstall-plugin",
            version="1.0.0",
            manifest={},
            directory_name="prepared-reinstall-plugin",
            permissions=["plugin.secret.write"],
            approved_permissions=["plugin.secret.write"],
        )

    create_plugin()
    adapter = SecretPortAdapter()
    request = SecretClaimRequest(
        plugin_id="prepared-reinstall-plugin",
        namespace="runtime",
        key="CAPABILITY",
        value="prepared-secret",
        claim_token="prepared-claim",
        expires_at=datetime(2099, 7, 17, 9, 0, tzinfo=timezone.utc),
    )
    prepared = adapter.prepare_write(request)
    Plugin.objects.get(name=request.plugin_id).delete()
    create_plugin()

    with pytest.raises(ValueError, match="预处理插件 Secret 与请求不匹配"):
        adapter.claim(request, prepared_value=prepared)

    assert PluginSecret.objects.filter(plugin__name=request.plugin_id).exists() is False


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_prepared_secret_resolve_revalidates_revocation_and_replacement():
    """预处理解析在吊销或替换后重新校验，不返回过期明文。"""
    from src.apps.plugin.models import Plugin

    Plugin.objects.create(
        name="prepared-resolve-plugin",
        version="1.0.0",
        manifest={},
        directory_name="prepared-resolve-plugin",
        permissions=["plugin.secret.write", "plugin.secret.read"],
        approved_permissions=["plugin.secret.write", "plugin.secret.read"],
    )
    adapter = SecretPortAdapter()
    first_request = SecretClaimRequest(
        plugin_id="prepared-resolve-plugin",
        namespace="runtime",
        key="CAPABILITY",
        value="first-resolve-secret",
        claim_token="first-resolve-claim",
        expires_at=datetime(2099, 7, 17, 9, 0, tzinfo=timezone.utc),
    )
    first = adapter.claim(first_request)
    lookup = SecretLookupRequest(
        plugin_id=first_request.plugin_id,
        namespace=first_request.namespace,
        key=first_request.key,
    )
    prepared = adapter.prepare_resolve(lookup)
    adapter.delete_claim(SecretCompareDeleteRequest(
        plugin_id=first_request.plugin_id,
        namespace=first_request.namespace,
        key=first_request.key,
        claim_token=first.claim_token,
        claim_id=first.claim_id,
        claim_generation=first.claim_generation,
    ))

    with pytest.raises(KeyError):
        adapter.resolve(lookup, prepared_resolution=prepared)

    replacement = adapter.claim(SecretClaimRequest(
        plugin_id=first_request.plugin_id,
        namespace=first_request.namespace,
        key=first_request.key,
        value="replacement-resolve-secret",
        claim_token="replacement-resolve-claim",
        expires_at=datetime(2099, 7, 18, 9, 0, tzinfo=timezone.utc),
    ))
    with pytest.raises(KeyError, match="changed during resolve"):
        adapter.resolve(lookup, prepared_resolution=prepared)

    assert replacement.claim_generation == first.claim_generation + 1
    assert adapter.resolve(lookup).value == "replacement-resolve-secret"


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_secret_claim_fingerprint_is_bound_to_plugin_instance_and_resource_key():
    """认领指纹绑定插件实例与资源键，相同明文产生不同指纹。"""
    from src.apps.plugin.models import Plugin, PluginSecret

    first_plugin = Plugin.objects.create(
        name="fingerprint-plugin-a",
        version="1.0.0",
        manifest={},
        directory_name="fingerprint-plugin-a",
        permissions=["plugin.secret.write"],
        approved_permissions=["plugin.secret.write"],
    )
    second_plugin = Plugin.objects.create(
        name="fingerprint-plugin-b",
        version="1.0.0",
        manifest={},
        directory_name="fingerprint-plugin-b",
        permissions=["plugin.secret.write"],
        approved_permissions=["plugin.secret.write"],
    )
    adapter = SecretPortAdapter()
    expires_at = datetime(2099, 7, 17, 9, 0, tzinfo=timezone.utc)
    for plugin_name, key in (
        (first_plugin.name, "TOKEN_A"),
        (first_plugin.name, "TOKEN_B"),
        (second_plugin.name, "TOKEN_A"),
    ):
        adapter.claim(SecretClaimRequest(
            plugin_id=plugin_name,
            namespace="runtime",
            key=key,
            value="same-plaintext-secret",
            claim_token=f"claim-{plugin_name}-{key}",
            expires_at=expires_at,
        ))

    fingerprints = list(
        PluginSecret.objects.filter(
            plugin__name__in=(first_plugin.name, second_plugin.name),
        ).values_list("value_fingerprint", flat=True)
    )
    assert len(fingerprints) == 3
    assert len(set(fingerprints)) == 3


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_secret_claim_expired_owner_can_be_replaced_with_new_generation():
    """过期认领可被新代次替换，复用同一行并递增代次。"""
    from django.utils import timezone as django_timezone

    from src.apps.plugin.models import Plugin, PluginSecret

    Plugin.objects.create(
        name="expired-claim-plugin",
        version="1.0.0",
        manifest={},
        directory_name="expired-claim-plugin",
        permissions=["plugin.secret.write", "plugin.secret.read"],
        approved_permissions=["plugin.secret.write", "plugin.secret.read"],
    )
    adapter = SecretPortAdapter()
    first = adapter.claim(SecretClaimRequest(
        plugin_id="expired-claim-plugin",
        namespace="runtime",
        key="CAPABILITY",
        value="first-secret",
        claim_token="claim-1",
        expires_at=datetime(2099, 7, 17, 9, 0, tzinfo=timezone.utc),
    ))
    PluginSecret.objects.filter(pk=first.claim_id).update(
        expires_at=django_timezone.now() - timedelta(seconds=1),
    )

    replacement = adapter.claim(SecretClaimRequest(
        plugin_id="expired-claim-plugin",
        namespace="runtime",
        key="CAPABILITY",
        value="second-secret",
        claim_token="claim-2",
        expires_at=datetime(2099, 7, 18, 9, 0, tzinfo=timezone.utc),
    ))

    assert replacement.claim_id == first.claim_id
    assert replacement.claim_generation == first.claim_generation + 1
    assert replacement.created is True
    assert adapter.resolve(SecretLookupRequest(
        plugin_id="expired-claim-plugin",
        namespace="runtime",
        key="CAPABILITY",
    )).value == "second-secret"


@pytest.mark.django_db(transaction=True)
def test_secret_port_compare_delete_missing_claim_is_stale():
    """比较删除不存在的认领判定为过期而非删除或重放。"""
    from src.apps.plugin.models import Plugin

    Plugin.objects.create(
        name="missing-claim-plugin",
        version="1.0.0",
        manifest={},
        directory_name="missing-claim-plugin",
        permissions=["plugin.secret.write"],
        approved_permissions=["plugin.secret.write"],
    )

    result = SecretPortAdapter().delete_claim(SecretCompareDeleteRequest(
        plugin_id="missing-claim-plugin",
        namespace="runtime",
        key="MISSING",
        claim_token="lease-generation-1",
        claim_id="00000000-0000-0000-0000-000000000001",
        claim_generation=1,
    ))

    assert (result.deleted, result.replayed, result.stale) == (False, False, True)


def _secret_gateway(plugin_id: str, permissions: set[str]):
    """构造绑定指定插件与权限集的能力网关测试夹具。"""
    from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway

    context = SimpleNamespace(
        permissions=sorted(permissions),
        has_permission=lambda permission: permission in permissions,
    )
    return PluginCapabilityGateway(
        SimpleNamespace(plugin_id=plugin_id, context=context),
        {},
    )


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_secret_gateway_audits_permission_rate_and_dto_denials_without_secrets():
    """网关对权限、限流与 DTO 拒绝均脱敏审计，不泄漏密钥内容。"""
    from src.apps.audit.models import Audit
    from src.apps.plugin.core.invocation import InvocationContextManager, create_invocation_context
    from src.apps.plugin.models import Plugin, PluginSecret
    from src.apps.user_manager.models import User

    actor = User.objects.create(
        userName="secret-denial-actor",
        password="x",
        passwordSalt="secret-denial-actor-salt",
    )
    Plugin.objects.create(
        name="secret-denial-plugin",
        version="1.0.0",
        manifest={},
        directory_name="secret-denial-plugin",
        permissions=["plugin.secret.write"],
        approved_permissions=["plugin.secret.write"],
    )
    invocation = create_invocation_context(
        caller_plugin_id="system",
        target_plugin_id="secret-denial-plugin",
        capability="plugin.route",
        callable_name="secret-denial-test",
        actor_user_id=actor.id,
        request_id="secret-denial-request-1",
    )
    secret_value = "must-never-appear-in-audit"
    secret_like_namespace = "TokenLikeSecret123"
    secret_like_key = "AnotherSecret456"

    with InvocationContextManager(invocation):
        with pytest.raises(PermissionError, match="缺少权限"):
            _secret_gateway("secret-denial-plugin", set()).call(
                "secrets.claim",
                secret_like_namespace,
                secret_like_key,
                secret_value,
                "claim-1",
            )

        malformed_gateway = _secret_gateway(
            "secret-denial-plugin",
            {"plugin.secret.write"},
        )
        with pytest.raises(ValueError, match="namespace"):
            malformed_gateway.call(
                "secrets.claim",
                "../runtime",
                "CAPABILITY",
                secret_value,
                "claim-1",
            )

        rate_limited_gateway = _secret_gateway(
            "secret-denial-plugin",
            {"plugin.secret.write"},
        )
        rate_limited_gateway._rate_windows["secrets.claim"] = [time.monotonic()] * 20
        with pytest.raises(PluginRateLimitError, match="速率限制") as exc_info:
            rate_limited_gateway.call(
                "secrets.claim",
                "runtime",
                "CAPABILITY",
                secret_value,
                "claim-1",
            )
        assert exc_info.value.retryable is True
        assert exc_info.value.retry_after > 0

    audits = list(Audit.objects.filter(action_id="plugin.secret.access").order_by("id"))
    assert [audit.user_id for audit in audits] == [actor.id, actor.id, actor.id]
    payloads = [audit.extension.payload for audit in audits]
    assert [payload["failure_type"] for payload in payloads] == [
        "PermissionError",
        "ValueError",
        "PluginRateLimitError",
    ]
    assert all(set(payload) == {
        "caller_plugin_id",
        "final_user_id",
        "operation",
        "resource_id",
        "result",
        "failure_type",
    } for payload in payloads)
    assert all(
        len(payload["resource_id"]) == 64
        and set(payload["resource_id"]) <= set("0123456789abcdef")
        for payload in payloads
    )
    rendered = json.dumps(
        [{"content": audit.content, "payload": payload} for audit, payload in zip(audits, payloads)],
        ensure_ascii=False,
    )
    assert secret_value not in rendered
    assert "claim-1" not in rendered
    assert secret_like_namespace not in rendered
    assert secret_like_key not in rendered
    assert PluginSecret.objects.filter(plugin__name="secret-denial-plugin").exists() is False


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_secret_gateway_rejects_mismatched_invocation_target_and_audits_anonymously():
    """调用上下文与目标插件不匹配时拒绝访问并以匿名身份脱敏审计。"""
    from src.apps.audit.models import Audit
    from src.apps.plugin.core.invocation import InvocationContextManager, create_invocation_context
    from src.apps.plugin.models import Plugin
    from src.apps.user_manager.models import User

    actor = User.objects.create(
        userName="secret-mismatch-actor",
        password="x",
        passwordSalt="secret-mismatch-actor-salt",
    )
    Plugin.objects.create(
        name="secret-target-plugin",
        version="1.0.0",
        manifest={},
        directory_name="secret-target-plugin",
        permissions=["plugin.secret.read"],
        approved_permissions=["plugin.secret.read"],
    )
    invocation = create_invocation_context(
        caller_plugin_id="system",
        target_plugin_id="different-plugin",
        capability="plugin.route",
        callable_name="secret-target-mismatch-test",
        actor_user_id=actor.id,
        request_id="secret-target-mismatch-request-1",
    )

    with InvocationContextManager(invocation):
        with pytest.raises(PermissionError, match="目标不匹配"):
            _secret_gateway(
                "secret-target-plugin",
                {"plugin.secret.read"},
            ).call("secrets.resolve", "runtime", "CAPABILITY")

    audit = Audit.objects.get(action_id="plugin.secret.access")
    assert audit.user_id is None
    payload = audit.extension.payload
    assert payload["caller_plugin_id"] == "secret-target-plugin"
    assert payload["final_user_id"] is None
    assert payload["operation"] == "resolve"
    assert payload["result"] == "failed"
    assert payload["failure_type"] == "PermissionError"
    assert len(payload["resource_id"]) == 64
    assert "namespace" not in payload and "key" not in payload


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_secret_gateway_prepares_cache_before_durable_database_transaction(monkeypatch):
    """密钥准备与解密均在持久化事务之外执行，不污染事务边界。"""
    from django.db import connection

    from src.apps.plugin.core.invocation import InvocationContextManager, create_invocation_context
    from src.apps.plugin.core.secrets import get_secret_service
    from src.apps.plugin.models import Plugin

    Plugin.objects.create(
        name="secret-cache-boundary-plugin",
        version="1.0.0",
        manifest={},
        directory_name="secret-cache-boundary-plugin",
        permissions=["plugin.secret.write"],
        approved_permissions=["plugin.secret.write"],
    )
    service = get_secret_service()
    original_key_version = service.current_key_version
    original_prepare = service.prepare_value
    original_decrypt = service.decrypt
    key_version_atomic_states = []
    prepare_atomic_states = []
    decrypt_atomic_states = []

    def checked_key_version():
        """记录调用时的原子块状态后委托原实现。"""
        key_version_atomic_states.append(connection.in_atomic_block)
        return original_key_version()

    def checked_prepare(*args, **kwargs):
        """记录准备值调用时的原子块状态后委托原实现。"""
        prepare_atomic_states.append(connection.in_atomic_block)
        return original_prepare(*args, **kwargs)

    def checked_decrypt(*args, **kwargs):
        """记录解密调用时的原子块状态后委托原实现。"""
        decrypt_atomic_states.append(connection.in_atomic_block)
        return original_decrypt(*args, **kwargs)

    monkeypatch.setattr(service, "current_key_version", checked_key_version)
    monkeypatch.setattr(service, "prepare_value", checked_prepare)
    monkeypatch.setattr(service, "decrypt", checked_decrypt)
    invocation = create_invocation_context(
        caller_plugin_id="system",
        target_plugin_id="secret-cache-boundary-plugin",
        capability="plugin.worker",
        callable_name="secret-cache-boundary-test",
        request_id="secret-cache-boundary-request-1",
    )
    with InvocationContextManager(invocation):
        gateway = _secret_gateway(
            "secret-cache-boundary-plugin",
            {"plugin.secret.write", "plugin.secret.read"},
        )
        gateway.call(
            "secrets.claim",
            "runtime",
            "CAPABILITY",
            "secret-value",
            "claim-1",
            expires_at=datetime(2099, 7, 17, 9, 0, tzinfo=timezone.utc),
        )
        resolved = gateway.call("secrets.resolve", "runtime", "CAPABILITY")

    assert resolved.value == "secret-value"
    assert key_version_atomic_states == [False]
    assert prepare_atomic_states == [False]
    assert decrypt_atomic_states == [False]


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_secret_gateway_rejects_ambient_database_transaction_before_preparation():
    """调用方已持有环境数据库事务时，网关在准备前拒绝密钥操作。"""
    from django.db import transaction

    from src.apps.audit.models import Audit
    from src.apps.plugin.core.invocation import InvocationContextManager, create_invocation_context
    from src.apps.plugin.models import Plugin, PluginSecret

    Plugin.objects.create(
        name="secret-ambient-transaction-plugin",
        version="1.0.0",
        manifest={},
        directory_name="secret-ambient-transaction-plugin",
        permissions=["plugin.secret.write"],
        approved_permissions=["plugin.secret.write"],
    )
    invocation = create_invocation_context(
        caller_plugin_id="system",
        target_plugin_id="secret-ambient-transaction-plugin",
        capability="plugin.worker",
        callable_name="secret-ambient-transaction-test",
        request_id="secret-ambient-transaction-request-1",
    )
    gateway = _secret_gateway(
        "secret-ambient-transaction-plugin",
        {"plugin.secret.write"},
    )

    with InvocationContextManager(invocation), transaction.atomic():
        with pytest.raises(PluginConflictError, match="数据库事务内"):
            gateway.call(
                "secrets.claim",
                "runtime",
                "CAPABILITY",
                "secret-value",
                "claim-1",
            )

    assert PluginSecret.objects.filter(
        plugin__name="secret-ambient-transaction-plugin",
    ).exists() is False
    audit = Audit.objects.get(action_id="plugin.secret.access")
    assert audit.extension.payload["result"] == "failed"
    assert audit.extension.payload["failure_type"] == "PluginConflictError"


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_secret_gateway_ambient_rollback_keeps_structured_redacted_fallback(caplog):
    """环境事务回滚后仍保留结构化脱敏的审计兜底记录。"""
    from django.db import transaction

    from src.apps.audit.models import Audit
    from src.apps.plugin.core.invocation import InvocationContextManager, create_invocation_context
    from src.apps.plugin.models import Plugin
    from src.apps.user_manager.models import User

    plugin_id = "secret-ambient-rollback-plugin"
    secret_like_namespace = "TokenLikeNamespace123"
    secret_like_key = "TokenLikeKey456"
    Plugin.objects.create(
        name=plugin_id,
        version="1.0.0",
        manifest={},
        directory_name=plugin_id,
        permissions=["plugin.secret.write"],
        approved_permissions=["plugin.secret.write"],
    )
    actor = User.objects.create(
        userName="secret-ambient-rollback-user",
        password="x",
        passwordSalt="secret-ambient-rollback-salt",
    )
    invocation = create_invocation_context(
        caller_plugin_id="system",
        target_plugin_id=plugin_id,
        capability="plugin.worker",
        callable_name="secret-ambient-rollback-test",
        actor_user_id=actor.id,
        request_id="secret-ambient-rollback-request-1",
    )

    with caplog.at_level(logging.WARNING, logger="src.apps.plugin.core.sdk_adapter"):
        with pytest.raises(PluginConflictError, match="数据库事务内"):
            with InvocationContextManager(invocation), transaction.atomic():
                _secret_gateway(plugin_id, {"plugin.secret.write"}).call(
                    "secrets.claim",
                    secret_like_namespace,
                    secret_like_key,
                    "secret-value",
                    "claim-1",
                )

    assert Audit.objects.filter(action_id="plugin.secret.access").exists() is False
    messages = [
        record.getMessage()
        for record in caplog.records
        if record.getMessage().startswith("plugin_secret_security_audit=")
    ]
    assert len(messages) == 1
    payload = json.loads(messages[0].split("=", 1)[1])
    assert payload["event"] == "plugin.secret.access"
    assert payload["caller_plugin_id"] == plugin_id
    assert payload["final_user_id"] == actor.id
    assert payload["request_id"] == "secret-ambient-rollback-request-1"
    assert payload["audit_failure_type"] == "ambient_transaction"
    assert len(payload["resource_id"]) == 64
    rendered = json.dumps(payload, ensure_ascii=False)
    assert secret_like_namespace not in rendered
    assert secret_like_key not in rendered
    assert "secret-value" not in rendered
    assert "claim-1" not in rendered


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_secret_gateway_binds_actor_and_persists_exact_redacted_audit_outcomes():
    """网关绑定最终用户身份并持久化精确的脱敏审计结果。"""
    from types import SimpleNamespace

    from src.apps.audit.models import Audit
    from src.apps.plugin.core.invocation import InvocationContextManager, create_invocation_context
    from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
    from src.apps.plugin.models import Plugin, PluginSecret
    from src.apps.user_manager.models import User

    actor = User.objects.create(
        userName="secret-gateway-actor",
        password="x",
        passwordSalt="secret-gateway-actor-salt",
    )
    Plugin.objects.create(
        name="secret-gateway-plugin",
        version="1.0.0",
        manifest={},
        directory_name="secret-gateway-plugin",
        permissions=["plugin.secret.write", "plugin.secret.read"],
        approved_permissions=["plugin.secret.write", "plugin.secret.read"],
    )
    context = SimpleNamespace(
        permissions=["plugin.secret.write", "plugin.secret.read"],
        has_permission=lambda permission: permission in {
            "plugin.secret.write",
            "plugin.secret.read",
        },
    )
    gateway = PluginCapabilityGateway(
        SimpleNamespace(plugin_id="secret-gateway-plugin", context=context),
        {},
    )
    invocation = create_invocation_context(
        caller_plugin_id="system",
        target_plugin_id="secret-gateway-plugin",
        capability="plugin.route",
        callable_name="secret-audit-test",
        actor_user_id=actor.id,
        request_id="secret-audit-request-1",
    )
    secret_value = "audit-super-secret-value"
    with InvocationContextManager(invocation):
        created = gateway.call(
            "secrets.claim",
            "runtime",
            "CAPABILITY",
            secret_value,
            "claim-1",
            metadata={"purpose": "audit-test"},
            expires_at=datetime(2099, 7, 17, 9, 0, tzinfo=timezone.utc),
        )
        replayed = gateway.call(
            "secrets.claim",
            "runtime",
            "CAPABILITY",
            secret_value,
            "claim-1",
            metadata={"purpose": "audit-test"},
            expires_at=datetime(2099, 7, 17, 9, 0, tzinfo=timezone.utc),
        )
        with pytest.raises(PluginConflictError):
            gateway.call(
                "secrets.claim",
                "runtime",
                "CAPABILITY",
                "different-secret",
                "claim-2",
                metadata={"purpose": "audit-test"},
                expires_at=datetime(2099, 7, 17, 9, 0, tzinfo=timezone.utc),
            )
        stale = gateway.call(
            "secrets.delete_claim",
            "runtime",
            "CAPABILITY",
            created["claim_token"],
            created["claim_id"],
            created["claim_generation"] + 1,
        )
        deleted = gateway.call(
            "secrets.delete_claim",
            "runtime",
            "CAPABILITY",
            created["claim_token"],
            created["claim_id"],
            created["claim_generation"],
        )

    assert created["created"] is True
    assert replayed["created"] is False
    assert stale == {"deleted": False, "replayed": False, "stale": True}
    assert deleted == {"deleted": True, "replayed": False, "stale": False}
    row = PluginSecret.objects.get(
        plugin__name="secret-gateway-plugin",
        namespace="runtime",
        key="CAPABILITY",
    )
    assert row.created_by_id == actor.id
    assert row.updated_by_id == actor.id

    audits = list(
        Audit.objects.filter(action_id="plugin.secret.access").order_by("id")
    )
    assert [audit.user_id for audit in audits] == [actor.id] * 5
    payloads = [audit.extension.payload for audit in audits]
    assert [payload["result"] for payload in payloads] == [
        "created",
        "replayed",
        "failed",
        "stale",
        "deleted",
    ]
    assert payloads[2]["failure_type"] == "PluginConflictError"
    rendered_audits = json.dumps(
        [{"content": audit.content, "payload": payload} for audit, payload in zip(audits, payloads)],
        ensure_ascii=False,
    )
    assert secret_value not in rendered_audits
    assert created["claim_token"] not in rendered_audits
    assert created["claim_id"] not in rendered_audits


@pytest.mark.django_db(transaction=True)
@override_settings(CACHES=LOCMEM_CACHES)
def test_secret_gateway_rolls_back_claim_when_audit_persistence_fails(monkeypatch):
    """审计持久化失败时认领事务整体回滚，不留半成品密钥。"""
    from types import SimpleNamespace

    from src.apps.plugin.core.invocation import InvocationContextManager, create_invocation_context
    from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
    from src.apps.plugin.models import Plugin, PluginSecret

    Plugin.objects.create(
        name="secret-audit-failure-plugin",
        version="1.0.0",
        manifest={},
        directory_name="secret-audit-failure-plugin",
        permissions=["plugin.secret.write"],
        approved_permissions=["plugin.secret.write"],
    )
    context = SimpleNamespace(
        permissions=["plugin.secret.write"],
        has_permission=lambda permission: permission == "plugin.secret.write",
    )
    gateway = PluginCapabilityGateway(
        SimpleNamespace(plugin_id="secret-audit-failure-plugin", context=context),
        {},
    )

    def fail_audit(_record):
        """模拟审计持久化不可用的失败注入。"""
        raise RuntimeError("audit unavailable")

    monkeypatch.setattr(
        "src.apps.audit.repositories.audit_repository.AuditRepository.create_operation",
        fail_audit,
    )
    invocation = create_invocation_context(
        caller_plugin_id="system",
        target_plugin_id="secret-audit-failure-plugin",
        capability="plugin.worker",
        callable_name="secret-audit-failure-test",
        actor_user_id=None,
        request_id="secret-audit-failure-request-1",
    )
    with InvocationContextManager(invocation):
        with pytest.raises(RuntimeError, match="audit unavailable"):
            gateway.call(
                "secrets.claim",
                "runtime",
                "CAPABILITY",
                "must-rollback",
                "claim-1",
                expires_at=datetime(2099, 7, 17, 9, 0, tzinfo=timezone.utc),
            )

    assert PluginSecret.objects.filter(
        plugin__name="secret-audit-failure-plugin",
        namespace="runtime",
        key="CAPABILITY",
    ).exists() is False


def test_sdk_context_exposes_secret_host_capability():
    """SDK 上下文暴露密钥宿主能力并转发为对应网关操作。"""
    gateway = _RecordingGateway()
    ctx = PluginContext("sample-plugin", gateway)

    store_result = ctx.secrets.store("project-1", "HF_TOKEN", "secret", metadata={"project_id": "project-1"})
    claim_result = ctx.secrets.claim(
        "project-1",
        "CLAIMED_TOKEN",
        "secret",
        "claim-1",
        metadata={"project_id": "project-1"},
    )
    describe_result = ctx.secrets.describe("project-1", "HF_TOKEN")
    resolve_result = ctx.secrets.resolve("project-1", "HF_TOKEN")
    delete_result = ctx.secrets.delete("project-1", "HF_TOKEN")
    delete_claim_result = ctx.secrets.delete_claim(
        "project-1",
        "CLAIMED_TOKEN",
        "claim-1",
        "00000000-0000-0000-0000-000000000001",
        1,
    )

    assert store_result["operation"] == "secrets.store"
    assert claim_result["operation"] == "secrets.claim"
    assert describe_result["operation"] == "secrets.describe"
    assert resolve_result["operation"] == "secrets.resolve"
    assert delete_result["operation"] == "secrets.delete"
    assert delete_claim_result["operation"] == "secrets.delete_claim"
    assert gateway.calls == [
        (
            "secrets.store",
            ("project-1", "HF_TOKEN", "secret"),
            {"metadata": {"project_id": "project-1"}, "expires_at": None},
        ),
        (
            "secrets.claim",
            ("project-1", "CLAIMED_TOKEN", "secret", "claim-1"),
            {"metadata": {"project_id": "project-1"}, "expires_at": None, "allow_reclaim": True},
        ),
        ("secrets.describe", ("project-1", "HF_TOKEN"), {}),
        ("secrets.resolve", ("project-1", "HF_TOKEN"), {}),
        ("secrets.delete", ("project-1", "HF_TOKEN"), {}),
        (
            "secrets.delete_claim",
            (
                "project-1",
                "CLAIMED_TOKEN",
                "claim-1",
                "00000000-0000-0000-0000-000000000001",
                1,
            ),
            {},
        ),
    ]
