"""安装修复插件的 Agent 工具注册契约。

agent-core 插件已删除，工具模块改经宿主的声明式系统服务 `agent_tools`
注册。本测试守住三件事：
- manifest 声明了 `system_services.agent_tools` 的两个 operation
- 不再声明 agent-core 依赖或它的 plugin.api 权限
- 模块声明结构与生命周期调用都走新通道
"""
from __future__ import annotations
from src.tests.plugin_modules import plugin_paths_for

import sys
from pathlib import Path

import pytest
import yaml


PLUGIN_ROOT = plugin_paths_for(__file__).root
MANIFEST_PATH = PLUGIN_ROOT / "plugin.yaml"

if str(PLUGIN_ROOT) not in sys.path:
    sys.path.insert(0, str(PLUGIN_ROOT))

from backend.definitions import MODULE_ID, build_repair_operation_module


@pytest.fixture(scope="module")
def manifest() -> dict:
    """读取插件清单。"""
    return yaml.safe_load(MANIFEST_PATH.read_text(encoding="utf-8"))


class TestManifestGrantsSystemService:
    """清单必须只为 agent_tools 系统服务声明所需操作与用途。"""

    def test_agent_tools_service_declared(self, manifest):
        """必须声明 module.register 与 module.unregister 两个操作。"""
        services = manifest.get("system_services") or {}
        operations = services.get("agent_tools")
        assert isinstance(operations, list) and operations
        assert {item["operation"] for item in operations} == {
            "module.register",
            "module.unregister",
        }

    def test_each_grant_has_purpose(self, manifest):
        """每条系统服务授权都必须写明用途说明。"""
        for operation in (manifest.get("system_services") or {}).get("agent_tools") or []:
            purpose = operation.get("purpose")
            assert isinstance(purpose, dict) and purpose
            assert all(str(value).strip() for value in purpose.values())

    def test_no_agent_core_dependency(self, manifest):
        """不得再依赖已删除的 agent-core 插件。"""
        dep_ids = {item["id"] for item in manifest.get("dependencies") or []}
        assert "agent-core" not in dep_ids

    def test_no_agent_core_plugin_permissions(self, manifest):
        """不得残留已删除插件的 plugin.api 权限声明。"""
        names = {item["permission"] for item in manifest.get("permissions") or []}
        leaked = {name for name in names if "agent-core" in name}
        assert leaked == set(), f"仍声明了已删除插件的权限: {sorted(leaked)}"

    def test_invoke_operation_hook_declared(self, manifest):
        """执行经 Hook 回插件，Hook 声明不能丢。"""
        names = {item["permission"] for item in manifest.get("permissions") or []}
        assert "plugin.hook" in names


class TestModuleDeclaration:
    """工具模块声明必须标记危险等级、审批门控与宿主用户权限码。"""

    def test_declares_module_identity(self):
        """模块 id、展示名与回调 Hook 名必须齐备。"""
        declaration = build_repair_operation_module()
        assert declaration.module_id == MODULE_ID
        assert declaration.display_name
        assert declaration.hook_name == "invoke_operation"

    def test_operation_is_dangerous_and_approval_gated(self):
        """SSH 直连执行任意命令必须走危险等级 + 审批。"""
        declaration = build_repair_operation_module()
        operations = {operation.operation_id: operation for operation in declaration.operations}
        operation = operations["execute_ssh_command"]
        assert operation.risk_level == "danger"
        assert operation.requires_approval is True
        # 必须是宿主用户权限码（util/permissions.py）；`node.command` 是插件
        # 平台作用域权限，不在用户权限码表里，会让非超管恒被拒。
        assert operation.required_permission == "node.edit"
        assert operation.parameters_schema["required"] == [
            "task_id",
            "command",
            "idempotency_key",
        ]
        # 命令必须限长，避免超长载荷绕过校验。
        assert operation.parameters_schema["properties"]["command"]["maxLength"] > 0


class TestLifecycleUsesSystemService:
    """生命周期必须经宿主 agent_tools 系统服务注册与注销工具模块。"""

    def test_on_load_registers_module(self):
        """加载时须注册恰好一个工具模块声明。"""
        from backend import on_load

        registered: list[object] = []

        class _AgentTools:
            """记录注册调用的伪 agent_tools 客户端。"""

            def register(self, declaration):
                """记录被注册的模块声明。

                Args:
                    declaration: 工具模块声明。

                Returns:
                    原样返回传入的声明。
                """
                registered.append(declaration)
                return declaration

        class _Ctx:
            """只提供 agent_tools 端口的最小上下文。"""

            agent_tools = _AgentTools()

        on_load(_Ctx())

        assert len(registered) == 1
        assert registered[0].module_id == MODULE_ID

    def test_on_unload_unregisters_module(self):
        """卸载时须按模块 id 注销工具模块。"""
        from backend import on_unload

        unregistered: list[str] = []

        class _AgentTools:
            """记录注销调用的伪 agent_tools 客户端。"""

            def unregister(self, module_id):
                """记录被注销的模块 id。

                Args:
                    module_id: 待注销的模块 id。

                Returns:
                    固定返回 True，表示注销成功。
                """
                unregistered.append(module_id)
                return True

        class _Ctx:
            """只提供 agent_tools 端口的最小上下文。"""

            agent_tools = _AgentTools()

        on_unload(_Ctx())

        assert unregistered == [MODULE_ID]
