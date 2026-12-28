"""后台节点维护系统服务的属主、提交时序与重试测试。"""

from uuid import uuid4

import pytest
from django.db import transaction

from src.apps.core.plugin_services.contracts import PluginInvocationIdentity
from src.apps.node_manager.models import Node, NodeMaintenanceWindow
from src.apps.node_manager.plugin_services import background_node_maintenance
from src.apps.node_manager.services.maintenance_mode import NodeMaintenanceModeService
from src.apps.node_manager.services.plugin_maintenance import cleanup_disabled_plugin_leases
from src.apps.plugin.models import Plugin
from src.plugin_sdk.errors import PluginConflictError, PluginNotFoundError, PluginPermissionError
from src.plugin_sdk.system.node_maintenance import BackgroundMaintenanceRequest


def identity(plugin="sample", source="worker", user=None):
    """构造插件调用身份（默认 worker 来源）。"""
    return PluginInvocationIdentity(plugin, user, (), str(uuid4()), source)


@pytest.mark.django_db(transaction=True)
def test_disabled_plugin_leases_cleanup_without_releasing_other_owners(monkeypatch):
    """被禁用插件的租约被清理，但不释放其他属主的维护窗口。"""
    Plugin.objects.create(name="sample", status="disabled")
    Plugin.objects.create(name="other", status="enabled")
    monkeypatch.setattr(NodeMaintenanceModeService, "process_approved", lambda _window: None)

    def finish(window):
        """把窗口标记为完成，模拟退出流程结束。"""
        NodeMaintenanceWindow.objects.filter(window_id=window).update(status="completed")

    monkeypatch.setattr(NodeMaintenanceModeService, "process_exit", finish)
    nodes = [Node.objects.create(name=f"owner-{index}", token_hash=f"test-hash-{index}", token_salt=f"test-salt-{index}") for index in range(2)]
    own = background_node_maintenance(identity(), BackgroundMaintenanceRequest(str(nodes[0].uuid), "lease"))
    other = background_node_maintenance(identity("other"), BackgroundMaintenanceRequest(str(nodes[1].uuid), "lease"))
    assert cleanup_disabled_plugin_leases() == 1
    assert NodeMaintenanceWindow.objects.get(window_id=own.window_id).status == "completed"
    assert NodeMaintenanceWindow.objects.get(window_id=other.window_id).status == "prechecking"
    assert cleanup_disabled_plugin_leases() == 0


@pytest.mark.django_db(transaction=True)
def test_background_maintenance_is_owned_and_starts_only_after_commit(monkeypatch):
    """后台维护窗口归属调用插件，且只在事务提交后启动。"""
    node = Node.objects.create(name="background-port", token_hash="test-hash", token_salt="test-salt")
    calls = []
    monkeypatch.setattr(NodeMaintenanceModeService, "process_approved", lambda window: calls.append(window))
    request = BackgroundMaintenanceRequest(str(node.uuid), "one")
    with pytest.raises(PluginPermissionError):
        background_node_maintenance(identity(source="http", user=1), request)
    with pytest.raises(RuntimeError):
        with transaction.atomic():
            background_node_maintenance(identity(), request)
            assert calls == []
            raise RuntimeError("rollback")
    assert NodeMaintenanceWindow.objects.count() == 0
    first = background_node_maintenance(identity(), request)
    again = background_node_maintenance(identity(), request)
    assert first.window_id == again.window_id
    assert calls == [first.window_id]
    with pytest.raises(PluginNotFoundError):
        background_node_maintenance(identity("other"), BackgroundMaintenanceRequest(str(node.uuid), "one", operation="status"))
    with pytest.raises(PluginConflictError):
        background_node_maintenance(identity(), BackgroundMaintenanceRequest(str(node.uuid), "one", reason="changed"))


@pytest.mark.django_db(transaction=True)
def test_background_exit_retries_interrupted_cleanup_and_completed_is_idempotent(monkeypatch):
    """退出流程中断后可重试，已完成的退出保持幂等。"""
    node = Node.objects.create(name="background-exit", token_hash="test-hash", token_salt="test-salt")
    monkeypatch.setattr(NodeMaintenanceModeService, "process_approved", lambda _window: None)
    first = background_node_maintenance(identity(), BackgroundMaintenanceRequest(str(node.uuid), "retry-exit"))
    NodeMaintenanceWindow.objects.filter(window_id=first.window_id).update(status="active")
    calls = []

    def interrupted(window):
        """首次调用模拟清理中断，之后标记窗口完成。"""
        calls.append(window)
        if len(calls) == 1:
            raise RuntimeError("interrupted cleanup")
        NodeMaintenanceWindow.objects.filter(window_id=window).update(status="completed")

    monkeypatch.setattr(NodeMaintenanceModeService, "process_exit", interrupted)
    request = BackgroundMaintenanceRequest(str(node.uuid), "retry-exit", operation="exit")
    with pytest.raises(RuntimeError, match="interrupted cleanup"):
        background_node_maintenance(identity(), request)
    assert NodeMaintenanceWindow.objects.get(window_id=first.window_id).status == "exiting"
    assert background_node_maintenance(identity(), request).status == "completed"
    assert background_node_maintenance(identity(), request).status == "completed"
    assert calls == [first.window_id, first.window_id]
    with pytest.raises(PluginNotFoundError):
        background_node_maintenance(identity("other"), request)


@pytest.mark.django_db(transaction=True)
def test_background_exit_cleanup_waits_for_commit_and_rolls_back(monkeypatch):
    """退出清理等待事务提交，回滚时不触发清理。"""
    node = Node.objects.create(name="background-exit-rollback", token_hash="test-hash", token_salt="test-salt")
    monkeypatch.setattr(NodeMaintenanceModeService, "process_approved", lambda _window: None)
    first = background_node_maintenance(identity(), BackgroundMaintenanceRequest(str(node.uuid), "exit-rollback"))
    NodeMaintenanceWindow.objects.filter(window_id=first.window_id).update(status="active")
    calls = []
    monkeypatch.setattr(NodeMaintenanceModeService, "process_exit", lambda window: calls.append(window))
    with pytest.raises(RuntimeError):
        with transaction.atomic():
            background_node_maintenance(identity(), BackgroundMaintenanceRequest(str(node.uuid), "exit-rollback", operation="exit"))
            assert not calls
            raise RuntimeError("rollback")
    assert NodeMaintenanceWindow.objects.get(window_id=first.window_id).status == "active"
    assert not calls
