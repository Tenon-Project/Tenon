"""插件公共服务注册表的单元测试。"""

from dataclasses import dataclass

import pytest

from src.apps.core.plugin_services.contracts import SystemOperationSpec, SystemServiceSpec
from src.apps.core.plugin_services.registry import SystemServiceRegistry
from src.apps.core.contracts.modules import ModuleManifest
from src.apps.core.modules.registry import ModuleManifestRegistry


@dataclass(frozen=True)
class Request:
    """测试用的操作请求载体。"""

    user_ids: tuple[int, ...]


@dataclass(frozen=True)
class Response:
    """测试用的操作响应载体。"""

    users: tuple[int, ...] = ()


def test_registry_rejects_duplicate_operation():
    """注册表拒绝同一服务下重复注册的操作名。"""
    operation = SystemOperationSpec(
        name="summaries.read",
        request_type=Request,
        response_type=Response,
        handler=lambda identity, request: Response(),
        effect="read",
    )

    with pytest.raises(ValueError, match="重复"):
        SystemServiceRegistry((SystemServiceSpec("users", (operation, operation)),))


def test_write_operation_requires_write_audit_level():
    """写操作必须声明写入级审计，audit=none 时构造失败。"""
    with pytest.raises(ValueError, match="写入"):
        SystemOperationSpec(
            name="repair.execute",
            request_type=Request,
            response_type=Response,
            handler=lambda identity, request: Response(),
            effect="write",
            audit="none",
        )


def test_registry_resolves_only_explicit_registered_operation():
    """注册表只能解析显式注册的操作，未注册名返回 None。"""
    operation = SystemOperationSpec(
        name="summaries.read",
        request_type=Request,
        response_type=Response,
        handler=lambda identity, request: Response(),
        effect="read",
    )
    registry = SystemServiceRegistry((SystemServiceSpec("users", (operation,)),))

    assert registry.get("users", "summaries.read") is operation
    assert registry.get("users", "arbitrary.call") is None


def test_module_registry_aggregates_plugin_service_specs():
    """模块清单注册表聚合各模块声明的插件公共服务规格。"""
    operation = SystemOperationSpec(
        name="summaries.read",
        request_type=Request,
        response_type=Response,
        handler=lambda identity, request: Response(),
        effect="read",
    )
    service = SystemServiceSpec("users", (operation,))
    registry = ModuleManifestRegistry(
        manifests=(
            ModuleManifest(module_id="users", label="用户", plugin_services=(service,)),
        )
    )

    assert registry.plugin_service_specs() == (service,)
    assert registry.plugin_service_registry().get("users", "summaries.read") is operation


def test_builtin_manifests_own_user_and_node_plugin_service_specs():
    """内置的用户与节点模块清单各自声明所需公共服务操作。"""
    from src.apps.node_manager.manifest import MODULE_MANIFEST as node_manifest
    from src.apps.user_manager.manifest import MODULE_MANIFEST as user_manifest

    registry = ModuleManifestRegistry(manifests=(user_manifest, node_manifest)).plugin_service_registry()

    assert registry.get("users", "summaries.read") is not None
    assert registry.get("users", "visible.list") is not None
    assert registry.get("nodes", "visible.list") is not None
    assert registry.get("nodes", "detail.read") is not None
    assert registry.get("nodes", "events.read") is not None
    assert registry.get("node_install", "repair_context.read") is not None
    assert registry.get("node_install", "repair_command.execute") is not None
    assert registry.get("node_install", "repair_session.attach") is not None
