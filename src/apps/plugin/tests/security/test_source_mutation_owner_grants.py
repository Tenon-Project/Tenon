"""通用的宿主侧源码变更授权校验，不依赖任何领域插件。"""
from types import SimpleNamespace

import pytest
from django.db import OperationalError

from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
from src.apps.plugin.core.source_mutation_policy import require_source_mutation_owner
from src.apps.plugin.models import PluginSourceMutationGrant

pytestmark = pytest.mark.django_db


def _gateway(owner, permissions):
    """以指定所有者与权限集合构造能力网关测试替身。"""
    plugin = SimpleNamespace(plugin_id=owner, context=SimpleNamespace(
        capability_set=None, permissions=frozenset(permissions)))
    return PluginCapabilityGateway(plugin, {})


@pytest.mark.parametrize("operation,method,permission,error", [
    ("edit_text", "source_edit.commit_git", "plugin.source.edit.commit", "Invalid code edit request"),
    ("add_files", "source_add.commit_git", "plugin.source.add.commit", "Invalid code upload request"),
])
def test_host_grant_and_existing_permission_are_both_required(operation, method, permission, error):
    """验证宿主所有者授权与既有权限码缺一不可，且授权撤销后立即失效。"""
    owner = "host-reviewed-fixture"
    with pytest.raises(PermissionError, match="host owner grant"):
        _gateway(owner, {permission}).call(method, {})
    grant = PluginSourceMutationGrant.objects.create(owner_plugin_id=owner, operation=operation)
    with pytest.raises(PermissionError):
        _gateway(owner, set()).call(method, {})
    with pytest.raises(PermissionError, match="host owner grant"):
        _gateway(owner + "-other", {permission}).call(method, {})
    with pytest.raises(ValueError, match=error):
        _gateway(owner, {permission}).call(method, {})
    grant.delete()
    with pytest.raises(PermissionError, match="host owner grant"):
        _gateway(owner, {permission}).call(method, {})


def test_owner_grant_is_exact_and_database_failure_is_closed(monkeypatch):
    """验证授权按精确所有者与操作匹配，数据库不可用时闭锁拒绝。"""
    owner = "host-reviewed-fixture"
    PluginSourceMutationGrant.objects.create(owner_plugin_id=owner, operation="edit_text")
    require_source_mutation_owner(owner, "edit_text")
    with pytest.raises(PermissionError, match="host owner grant"):
        require_source_mutation_owner(owner, "add_files")
    with pytest.raises(PermissionError, match="host owner grant"):
        require_source_mutation_owner(owner + ":suffix", "edit_text")

    def unavailable(**_):
        """模拟授权表查询时数据库不可用。"""
        raise OperationalError("database not available")

    monkeypatch.setattr(PluginSourceMutationGrant.objects, "filter", unavailable)
    with pytest.raises(PermissionError, match="host grant unavailable"):
        require_source_mutation_owner(owner, "edit_text")
