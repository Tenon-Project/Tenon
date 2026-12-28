"""真实数据库持久化与流保护契约的单调性验证。"""
import pytest

from src.apps.plugin.core.realtime_stream_contract import (
    assert_stream_contract_current, persist_stream_contract,
)
from src.apps.plugin.core.realtime_stream_policy import compile_stream_policies, StreamPolicyError
from src.apps.plugin.models import Plugin, PluginStreamAuthorizationContract


def _policy(rules):
    """以探测插件身份编译给定规则为流策略集合。"""
    return compile_stream_policies("stream-contract-probe", rules,
                                   allowed_api_names=frozenset(), allowed_lease_owners=frozenset())


@pytest.mark.django_db(transaction=True)
def test_contract_survives_reload_and_rejects_policy_removal_or_replacement():
    """验证契约跨重载存活：允许单调新增，拒绝移除、替换与禁用后核验。"""
    plugin = Plugin.objects.create(name="stream-contract-probe", version="1", status="enabled")
    rule = {"path": "protected/events", "host_superuser": True}
    additional = {"path": "other/events", "host_superuser": True}
    empty, original, expanded = _policy([]), _policy([rule]), _policy([rule, additional])
    persist_stream_contract(empty)
    assert_stream_contract_current(empty)
    assert not PluginStreamAuthorizationContract.objects.filter(plugin=plugin).exists()
    persist_stream_contract(original)
    assert_stream_contract_current(original)
    with pytest.raises(StreamPolicyError, match="removed or changed"):
        persist_stream_contract(empty)
    with pytest.raises(StreamPolicyError, match="removed or changed"):
        persist_stream_contract(_policy([additional]))
    assert_stream_contract_current(original)
    persist_stream_contract(expanded)
    assert_stream_contract_current(_policy([additional, {**rule, "binding": "none"}]))
    with pytest.raises(StreamPolicyError, match="contract changed"):
        assert_stream_contract_current(original)
    with pytest.raises(StreamPolicyError, match="removed or changed"):
        persist_stream_contract(original)
    plugin.status = "disabled"
    plugin.save(update_fields=["status"])
    with pytest.raises(StreamPolicyError, match="not enabled"):
        assert_stream_contract_current(expanded)


@pytest.mark.django_db(transaction=True)
def test_corrupt_or_missing_persisted_contract_never_allows_protected_stream():
    """验证持久化契约损坏、非法或插件缺失时受保护流一律拒绝。"""
    plugin = Plugin.objects.create(name="stream-contract-probe", version="1", status="enabled")
    declared = _policy([{"path": "protected/events", "host_superuser": True}])
    with pytest.raises(StreamPolicyError, match="contract changed"):
        assert_stream_contract_current(declared)
    row = PluginStreamAuthorizationContract.objects.create(plugin=plugin, fingerprints=["bad"])
    with pytest.raises(StreamPolicyError, match="invalid"):
        persist_stream_contract(declared)
    with pytest.raises(StreamPolicyError, match="invalid"):
        assert_stream_contract_current(declared)
    row.delete()
    plugin.delete()
    with pytest.raises(StreamPolicyError, match="unavailable"):
        persist_stream_contract(declared)


@pytest.mark.postgresql
@pytest.mark.django_db(transaction=True)
def test_parallel_contract_upgrade_does_not_erase_prior_rules():
    """验证并行契约升级仅一个成功，且既有规则指纹不被擦除（PostgreSQL）。"""
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    from django.db import close_old_connections, connection

    assert connection.vendor == "postgresql"
    plugin = Plugin.objects.create(name="stream-contract-probe", version="1", status="enabled")
    original = {"path": "protected/events", "host_superuser": True}
    persist_stream_contract(_policy([original]))
    a = _policy([original, {"path": "a/events", "host_superuser": True}])
    b = _policy([original, {"path": "b/events", "host_superuser": True}])
    barrier = Barrier(2)

    def upgrade(policy):
        """栅栏对齐后尝试持久化契约，冲突时返回 False。"""
        close_old_connections()
        try:
            barrier.wait(timeout=5)
            try:
                persist_stream_contract(policy)
            except StreamPolicyError:
                return False
            return True
        finally:
            close_old_connections()

    with ThreadPoolExecutor(max_workers=2) as workers:
        results = list(workers.map(upgrade, (a, b)))
    assert sorted(results) == [False, True], results
    winner = a if results[0] else b
    row = PluginStreamAuthorizationContract.objects.get(plugin=plugin)
    assert row.fingerprints == list(winner.contract_fingerprints())
    assert_stream_contract_current(winner)
    assert set(_policy([original]).contract_fingerprints()).issubset(row.fingerprints)
