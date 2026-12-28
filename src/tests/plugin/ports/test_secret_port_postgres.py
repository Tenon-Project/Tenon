"""PostgreSQL 语义下 Secret claim/store 并发竞态的集成测试。"""
from __future__ import annotations

from datetime import datetime, timezone
from threading import Barrier, Thread

import pytest
from django.db import close_old_connections, connection
from django.test import override_settings

from src.apps.plugin.core.port_adapters import SecretPortAdapter
from src.apps.plugin.ports.secrets import (
    SecretClaimRequest,
    SecretCompareDeleteRequest,
    SecretWriteRequest,
)
from src.plugin_sdk.errors import PluginConflictError


pytestmark = [pytest.mark.integration, pytest.mark.django_db(transaction=True), pytest.mark.postgresql]


_LOCMEM_CACHES = {
    "default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"},
}
_EXPIRY = datetime(2099, 7, 17, 9, 0, tzinfo=timezone.utc)


def _require_postgresql() -> None:
    """非 PostgreSQL 后端时跳过本组竞态测试。"""
    if connection.vendor != "postgresql":
        pytest.skip("requires PostgreSQL unique-conflict and row-lock semantics")


def _create_plugin(plugin_id: str) -> None:
    """创建带 Secret 读写权限的测试插件。"""
    from src.apps.plugin.models import Plugin

    Plugin.objects.create(
        name=plugin_id,
        version="1.0.0",
        manifest={},
        directory_name=plugin_id,
        permissions=["plugin.secret.write", "plugin.secret.read"],
        approved_permissions=["plugin.secret.write", "plugin.secret.read"],
    )


def _claim_request(plugin_id: str, *, claim_token: str, value: str) -> SecretClaimRequest:
    """构造指向同一 Secret 键的认领请求。"""
    return SecretClaimRequest(
        plugin_id=plugin_id,
        namespace="runtime",
        key="CAPABILITY",
        value=value,
        claim_token=claim_token,
        metadata={"purpose": "postgres-race"},
        expires_at=_EXPIRY,
    )


def _run_threads(*callbacks):
    """用栅栏对齐后并发执行各回调，返回结果与异常列表。"""
    barrier = Barrier(len(callbacks))
    results: list[object] = []
    errors: list[BaseException] = []

    def run(callback) -> None:
        """独立连接中等待栅栏后执行回调并收集结果或异常。"""
        close_old_connections()
        try:
            barrier.wait(5)
            results.append(callback())
        except BaseException as exc:  # pragma: no cover - asserted by parent
            errors.append(exc)
        finally:
            close_old_connections()

    threads = [Thread(target=run, args=(callback,), daemon=True) for callback in callbacks]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join(10)
    assert all(thread.is_alive() is False for thread in threads)
    return results, errors


@override_settings(CACHES=_LOCMEM_CACHES)
def test_postgresql_same_secret_claim_converges_on_one_generation() -> None:
    """相同认领事实的并发 claim 应收敛为同一代次，仅一方计为新建。"""
    _require_postgresql()
    plugin_id = "pg-secret-same"
    _create_plugin(plugin_id)
    request = _claim_request(plugin_id, claim_token="generation-1", value="same-secret")

    results, errors = _run_threads(
        lambda: SecretPortAdapter().claim(request),
        lambda: SecretPortAdapter().claim(request),
    )

    assert errors == []
    assert sorted(result.created for result in results) == [False, True]
    from src.apps.plugin.models import PluginSecret

    rows = PluginSecret.objects.filter(plugin__name=plugin_id, namespace="runtime", key="CAPABILITY")
    assert rows.count() == 1
    assert rows.get().claim_token == "generation-1"


@override_settings(CACHES=_LOCMEM_CACHES)
def test_postgresql_different_secret_claims_have_one_winner() -> None:
    """不同事实的并发 claim 只能有一个赢家，另一方抛冲突。"""
    _require_postgresql()
    plugin_id = "pg-secret-different"
    _create_plugin(plugin_id)
    first = _claim_request(plugin_id, claim_token="generation-1", value="first-secret")
    second = _claim_request(plugin_id, claim_token="generation-2", value="second-secret")

    results, errors = _run_threads(
        lambda: SecretPortAdapter().claim(first),
        lambda: SecretPortAdapter().claim(second),
    )

    assert len(results) == 1
    assert results[0].created is True
    assert len(errors) == 1
    assert type(errors[0]) is PluginConflictError
    from src.apps.plugin.models import PluginSecret

    row = PluginSecret.objects.get(plugin__name=plugin_id, namespace="runtime", key="CAPABILITY")
    assert row.claim_token in {"generation-1", "generation-2"}


@override_settings(CACHES=_LOCMEM_CACHES)
def test_postgresql_claim_and_legacy_store_cannot_overwrite_each_other() -> None:
    """并发 claim 与 legacy store 互不覆盖，冲突方抛 PluginConflictError。"""
    _require_postgresql()
    plugin_id = "pg-secret-legacy"
    _create_plugin(plugin_id)
    claim = _claim_request(plugin_id, claim_token="generation-1", value="claimed-secret")
    legacy = SecretWriteRequest(
        plugin_id=plugin_id,
        namespace="runtime",
        key="CAPABILITY",
        value="legacy-secret",
    )

    results, errors = _run_threads(
        lambda: SecretPortAdapter().claim(claim),
        lambda: SecretPortAdapter().store(legacy),
    )

    assert len(results) == 1
    assert len(errors) == 1
    assert type(errors[0]) is PluginConflictError
    from src.apps.plugin.models import PluginSecret

    row = PluginSecret.objects.get(plugin__name=plugin_id, namespace="runtime", key="CAPABILITY")
    resolved = SecretPortAdapter().resolve({
        "plugin_id": plugin_id,
        "namespace": "runtime",
        "key": "CAPABILITY",
    })
    if row.claim_token:
        assert row.claim_token == "generation-1"
        assert resolved.value == "claimed-secret"
    else:
        assert resolved.value == "legacy-secret"


@override_settings(CACHES=_LOCMEM_CACHES)
def test_postgresql_late_old_delete_cannot_revoke_replacement_generation() -> None:
    """迟到的旧代删除不能撤销已替换的新代认领。"""
    _require_postgresql()
    plugin_id = "pg-secret-replacement"
    _create_plugin(plugin_id)
    adapter = SecretPortAdapter()
    first = _claim_request(plugin_id, claim_token="generation-1", value="first-secret")
    second = _claim_request(plugin_id, claim_token="generation-2", value="second-secret")
    first_claim = adapter.claim(first)
    adapter.delete_claim(SecretCompareDeleteRequest(
        plugin_id=plugin_id,
        namespace="runtime",
        key="CAPABILITY",
        claim_token="generation-1",
        claim_id=first_claim.claim_id,
        claim_generation=first_claim.claim_generation,
    ))

    results, errors = _run_threads(
        lambda: SecretPortAdapter().claim(second),
        lambda: SecretPortAdapter().delete_claim(SecretCompareDeleteRequest(
            plugin_id=plugin_id,
            namespace="runtime",
            key="CAPABILITY",
            claim_token="generation-1",
            claim_id=first_claim.claim_id,
            claim_generation=first_claim.claim_generation,
        )),
    )

    assert errors == []
    assert len(results) == 2
    from src.apps.plugin.models import PluginSecret

    row = PluginSecret.objects.get(plugin__name=plugin_id, namespace="runtime", key="CAPABILITY")
    assert row.claim_token == "generation-2"
    assert row.revoked_at is None
    assert SecretPortAdapter().resolve({
        "plugin_id": plugin_id,
        "namespace": "runtime",
        "key": "CAPABILITY",
    }).value == "second-secret"
