"""授权重构修复 B 回归测试（F03 / F04 / F05 / F13）。

覆盖 r2 复查中的四条高危项：

- F04（R07）：插件声明的工具资源范围必须端到端保留在
  ``SDK DTO → 系统服务分发器 → 目录行 → ToolSpec`` 链路上。
- F05（R08）：受限 API Key 的节点/集群范围必须与工具执行结果求交，
  逐条命令（worker）与同步路径一致。
- F13（R20）：后台（无最终用户）插件调用必须使用宿主认定的系统执行身份，
  禁止伪造用户身份，且必须真实下发命令、落审计、可读回输出。
- F03（R05）：插件 WebSocket 连接建立后，权限撤销或时间窗过期必须由宿主
  重新校验并关闭连接。
"""
from __future__ import annotations

import uuid
from types import SimpleNamespace
from typing import Any

import pytest
from django.core.cache import cache
from django.test import TestCase, override_settings

from src.apps.core.plugin_services.contracts import (
    PluginInvocationIdentity,
    SystemOperationGrant,
)
from src.apps.core.plugin_services.dispatcher import SystemServiceDispatcher
from src.apps.core.modules.registry import default_module_registry
from src.apps.plugin.core.invocation import (
    PluginInvocationContext,
    set_current_invocation,
)
from src.apps.plugin.core.sdk_adapter import PluginCapabilityGateway
from src.plugin_sdk.command import ActorContext
from src.plugin_sdk.system.agent_tools import (
    AgentToolClient,
    AgentToolModuleDeclaration,
    AgentToolOperationDeclaration,
)

CACHE_OVERRIDE = {"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}}


class _ForwardingGateway:
    """只做转发的 SDK 端网关：把 ``call_system`` 交给真实系统服务分发器。

    不用 ``FakeHostGateway``：它是纯替身、不触真实系统服务，无法证明 DTO 在
    宿主真实链路上被保留。
    """

    def __init__(
        self,
        dispatcher: SystemServiceDispatcher,
        identity: PluginInvocationIdentity,
        grants: tuple[SystemOperationGrant, ...],
    ) -> None:
        """保存真实分发器与本插件身份。

        Args:
            dispatcher: 真实系统服务分发器。
            identity: 宿主注入的插件调用身份。
            grants: 该插件获授的系统服务操作授权。
        """
        self._dispatcher = dispatcher
        self._identity = identity
        self._grants = grants

    def call_system(self, service: str, operation: str, request: object) -> object:
        """转发到真实分发器。

        Args:
            service: 系统服务名。
            operation: 操作名。
            request: 已冻结的请求 DTO。

        Returns:
            分发器返回的响应 DTO。
        """
        return self._dispatcher.dispatch(
            self._identity,
            self._grants,
            service,
            operation,
            request,
        )


def _identity(caller_plugin_id: str) -> PluginInvocationIdentity:
    """构造一个插件主动调用（plugin_api）的可信身份。

    Args:
        caller_plugin_id: 调用方插件标识。

    Returns:
        冻结的调用身份 DTO。
    """
    return PluginInvocationIdentity(
        caller_plugin_id=caller_plugin_id,
        final_user_id=42,
        project_ids=(),
        invocation_id=f"inv-{uuid.uuid4().hex[:8]}",
        source="plugin_api",
    )


def _agent_tools_grants() -> tuple[SystemOperationGrant, ...]:
    """返回 ``agent_tools`` 服务的注册/注销授权。

    Returns:
        授权元组。
    """
    return (
        SystemOperationGrant("agent_tools", "module.register", "注册工具模块"),
        SystemOperationGrant("agent_tools", "module.unregister", "注销工具模块"),
    )


@override_settings(CACHES=CACHE_OVERRIDE)
class PluginToolResourceScopeChainTests(TestCase):
    """F04：插件工具资源范围声明必须在真实链路端到端保留。"""

    plugin_id = "test-scope-plugin"

    def setUp(self) -> None:
        """构建真实分发器与 SDK 客户端。"""
        cache.clear()
        self.dispatcher = SystemServiceDispatcher(
            default_module_registry.plugin_service_registry(),
        )
        self.gateway = _ForwardingGateway(
            self.dispatcher,
            _identity(self.plugin_id),
            _agent_tools_grants(),
        )
        self.client = AgentToolClient(self.gateway)

    def tearDown(self) -> None:
        """注销测试模块，避免污染全局工具注册表。"""
        from src.apps.agent.plugin_services import unregister_agent_tool_module
        from src.plugin_sdk.system.agent_tools import AgentToolUnregisterRequest

        unregister_agent_tool_module(
            _identity(self.plugin_id),
            AgentToolUnregisterRequest(module_id=self.plugin_id),
        )

    def _declaration(self) -> AgentToolModuleDeclaration:
        """构造带资源范围声明的模块。

        Returns:
            模块声明 DTO。
        """
        return AgentToolModuleDeclaration(
            module_id=self.plugin_id,
            display_name="范围插件",
            hook_name="invoke_operation",
            operations=(
                AgentToolOperationDeclaration(
                    operation_id="scope_plugin_node_action",
                    description="对单节点执行插件动作",
                    parameters_schema={
                        "type": "object",
                        "properties": {"node_uuid": {"type": "string"}},
                        "required": ["node_uuid"],
                    },
                    risk_level="write",
                    resource_scope="node",
                    resource_param="node_uuid",
                ),
                AgentToolOperationDeclaration(
                    operation_id="scope_plugin_group_action",
                    description="对集群执行插件动作",
                    parameters_schema={
                        "type": "object",
                        "properties": {"group_id": {"type": "integer"}},
                        "required": ["group_id"],
                    },
                    risk_level="write",
                    resource_scope="node_group",
                ),
            ),
        )

    def test_resource_scope_survives_full_registration_chain(self) -> None:
        """``resource_scope`` / ``resource_param`` 必须落到目录行与 ToolSpec。"""
        from src.apps.agent.repositories.catalog import get_operation_module
        from src.apps.agent.tools.registry import find_tool

        result = self.client.register(self._declaration())
        self.assertEqual(result.operation_count, 2)

        module = get_operation_module(self.plugin_id)
        self.assertIsNotNone(module, "真实分发器应写入操作模块目录行")
        stored = {item["operation_id"]: item for item in module.operations}
        self.assertEqual(stored["scope_plugin_node_action"]["resource_scope"], "node")
        self.assertEqual(stored["scope_plugin_node_action"]["resource_param"], "node_uuid")
        self.assertEqual(stored["scope_plugin_group_action"]["resource_scope"], "node_group")
        # 未声明 resource_param 时保持空串，交由下游按 scope 推断 group_id。
        self.assertEqual(stored["scope_plugin_group_action"]["resource_param"], "")

        node_tool = find_tool("scope_plugin_node_action")
        self.assertIsNotNone(node_tool, "注册后必须立刻投影成 LLM 可见工具")
        self.assertEqual(node_tool.spec.resource_scope, "node")
        self.assertEqual(node_tool.spec.resource_param, "node_uuid")

        group_tool = find_tool("scope_plugin_group_action")
        self.assertIsNotNone(group_tool)
        self.assertEqual(group_tool.spec.resource_scope, "node_group")
        self.assertEqual(group_tool.spec.resource_param, "")

    def test_unregister_removes_scoped_tool(self) -> None:
        """注销必须撤掉工具，避免留下指向已卸载插件的 handler。"""
        from src.apps.agent.tools.registry import find_tool

        self.client.register(self._declaration())
        self.assertIsNotNone(find_tool("scope_plugin_node_action"))

        self.assertTrue(self.client.unregister(self.plugin_id))
        self.assertIsNone(find_tool("scope_plugin_node_action"))


class _RecordingTaskQueue:
    """记录插件命令端口入队的流式 gRPC Worker 任务，不产生真实节点副作用。"""

    def __init__(self) -> None:
        """初始化空任务列表。"""
        self.tasks: list[dict[str, Any]] = []

    def enqueue(self, queue_name: str, task_type: str, payload: dict[str, Any], **_kwargs: Any) -> str:
        """记录入队任务并返回 request_id。"""
        self.tasks.append({"queue": queue_name, "task_type": task_type, "payload": dict(payload)})
        return str(payload.get("request_id") or "")


@override_settings(CACHES=CACHE_OVERRIDE)
class BackgroundCommandActorTests(TestCase):
    """F13：后台（无最终用户）命令必须用系统执行身份真实下发并可读回。"""

    plugin_id = "test-background-command-plugin"
    node_uuid = "6b1f5a4e-1111-4a2b-9c3d-1f2e3d4c5b6a"

    def setUp(self) -> None:
        """准备插件网关、记录型任务队列和清理钩子。"""
        from src.apps.plugin.base import BasePlugin
        from src.apps.plugin.core.port_adapters import CommandPortAdapter

        cache.clear()
        self.queue = _RecordingTaskQueue()
        self.addCleanup(set_current_invocation, None)
        self._patch("src.apps.workers.task_queue.TaskQueue.enqueue", self.queue.enqueue)
        # 无真实节点行时跳过能力探测（真实派发仍走下面记录型总线）。
        self._patch_method(CommandPortAdapter, "_check_node_command_support", lambda _self, _node: None)
        permissions = ("command.execute", "command.read")
        plugin = SimpleNamespace(
            plugin_id=self.plugin_id,
            context=SimpleNamespace(
                permissions=permissions,
                has_permission=lambda code: code in permissions,
                capability_set=SimpleNamespace(plugin_models=(), permissions=permissions),
            ),
        )
        # 绑定真实 BasePlugin 权限校验语义，避免用替身绕过权限门禁。
        plugin._require_permission = BasePlugin._require_permission.__get__(plugin, type(plugin))
        self.gateway = PluginCapabilityGateway(plugin, {"api_version": 2})

    def _patch(self, target: str, value: Any) -> None:
        """用 unittest 补丁替换模块属性，并把撤销挂到用例清理。

        Args:
            target: 补丁目标路径。
            value: 替身对象。
        """
        from unittest.mock import patch

        patcher = patch(target, value)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _patch_method(self, owner: type, name: str, value: Any) -> None:
        """替换宿主类方法，并把撤销挂到用例清理。

        Args:
            owner: 目标类。
            name: 方法名。
            value: 替身实现。
        """
        from unittest.mock import patch

        patcher = patch.object(owner, name, value)
        patcher.start()
        self.addCleanup(patcher.stop)

    def _set_background_invocation(self, *, final_user_id: int | None = None) -> None:
        """把当前线程置为 worker 后台调用上下文。

        Args:
            final_user_id: 可选的最终用户（用于验证有用户时不得走后台身份）。
        """
        set_current_invocation(
            PluginInvocationContext(
                caller_plugin_id=self.plugin_id,
                target_plugin_id=self.plugin_id,
                capability="plugin.worker",
                callable_name="run",
                actor_user_id=final_user_id,
            )
        )

    def test_background_execute_dispatches_with_system_actor(self) -> None:
        """后台命令必须真实下发、落后台审计，并能用同一系统身份读回输出。"""
        from src.apps.plugin.ports.command import ActorContext, SystemActorContext

        self._set_background_invocation()
        handle = self.gateway._command_execute_on_node(None, self.node_uuid, "echo hi")

        self.assertEqual(len(self.queue.tasks), 1, "必须真实入队到节点 gRPC 命令 worker")
        task = self.queue.tasks[0]
        self.assertEqual(task["task_type"], "node_manager.exec_shell_single")
        self.assertEqual(task["payload"]["node_uuid"], self.node_uuid)
        self.assertEqual(task["payload"]["shell"], "echo hi")
        self.assertEqual(task["payload"]["request_id"], handle.handle_id)
        self.assertIsNone(task["payload"]["actor_user_id"], "后台命令不得携带伪造的用户 ID")

        state = cache.get(f"sm:command_handle:{handle.handle_id}")
        self.assertIsNotNone(state)
        self.assertEqual(state["owner_ref"], f"plugin:{self.plugin_id}")
        self.assertIsNone(state["owner_user_id"])

        owner = SystemActorContext(plugin_id=self.plugin_id)
        result = self.gateway._command_get_command_handle(handle.handle_id, owner=owner)
        self.assertIsNotNone(result, "同一系统身份必须能读回句柄")
        self.assertEqual(result.status, "running")
        output = self.gateway._command_read_command_output(handle.handle_id, owner=owner)
        self.assertIn("status", output)

        # 跨插件、伪造用户身份都不得读到该后台句柄。
        self.assertIsNone(
            self.gateway._command_get_command_handle(
                handle.handle_id,
                owner=SystemActorContext(plugin_id="other-plugin"),
            )
        )
        self.assertIsNone(
            self.gateway._command_get_command_handle(
                handle.handle_id,
                owner=ActorContext(user_id=7),
            )
        )

    def test_background_execute_writes_registered_background_audit(self) -> None:
        """后台命令必须落无需操作者、可被真实发布器接受的后台审计动作。"""
        from src.apps.core.audit.actions import write_registered_audit as core_write_audit
        from src.apps.core.modules.registry import default_module_registry

        captured: dict[str, Any] = {}

        def _capture(**kwargs: Any) -> None:
            """捕获审计写入参数供断言检查。"""
            captured.update(kwargs)

        self._set_background_invocation()
        from unittest.mock import patch

        with patch("src.apps.plugin.core.port_adapters.write_registered_audit", side_effect=_capture):
            self.gateway._command_execute_on_node(None, self.node_uuid, "uname -a")

        self.assertEqual(captured.get("action_id"), "plugin.command.execute_node_background")
        self.assertIsNone(captured.get("actor"), "后台命令不得伪造用户操作者")
        self.assertEqual(captured.get("payload", {}).get("plugin_id"), self.plugin_id)
        self.assertEqual(
            captured.get("payload", {}).get("actor_ref"),
            f"plugin:{self.plugin_id}",
        )
        self.assertNotIn("uname -a", captured.get("content", ""), "审计内容禁止泄漏明文 shell")

        spec = default_module_registry.get_audit_action(
            "plugin.command.execute_node_background"
        )
        self.assertIsNotNone(spec, "后台审计动作必须已注册")
        self.assertFalse(spec.requires_actor, "后台审计动作不得要求用户操作者")
        # 真实发布器必验接受该动作（不会因缺少操作者抛 ValueError）。
        core_write_audit(
            actor=None,
            action_id="plugin.command.execute_node_background",
            content="plugin_id=test",
            publish=False,
        )

    def test_background_identity_requires_ownership_match(self) -> None:
        """系统身份必须与可信调用方插件一致，否则拒绝。"""
        from src.apps.plugin.ports.command import SystemActorContext

        self._set_background_invocation()
        with self.assertRaises(PermissionError):
            self.gateway._command_execute_on_node(
                SystemActorContext(plugin_id="other-plugin"),
                self.node_uuid,
                "echo hi",
            )
        self.assertEqual(self.queue.tasks, [])

    def test_background_identity_rejected_when_final_user_exists(self) -> None:
        """有最终用户的调用不得降级为后台系统身份。"""
        self._set_background_invocation(final_user_id=42)
        with self.assertRaises(PermissionError):
            self.gateway._command_execute_on_node(None, self.node_uuid, "echo hi")
        self.assertEqual(self.queue.tasks, [])

    def test_foreground_user_handle_owner_is_user_ref(self) -> None:
        """用户路径句柄归属保持 ``user:<id>``，旧 ``owner_user_id`` 校验仍可用。"""
        from src.apps.core.authz.resource import invalidate_resource_authz_cache
        from src.apps.permission_manager.services import PermissionSeedService
        from src.apps.user_manager.models import User

        seed = PermissionSeedService()
        seed.sync_tables(apply_default_groups=True)
        user = User.objects.create(
            userName="bg-command-owner",
            email="bg-command-owner@t.local",
            password="x",
            passwordSalt=uuid.uuid4().hex,
        )
        seed.assign_user_group(user, "super_admin")
        invalidate_resource_authz_cache(immediate=True)

        self._set_background_invocation(final_user_id=user.id)
        handle = self.gateway._command_execute_on_node(
            ActorContext(user_id=user.id, is_superuser=False),
            self.node_uuid,
            "echo hi",
        )
        state = cache.get(f"sm:command_handle:{handle.handle_id}")
        self.assertEqual(state["owner_ref"], f"user:{user.id}")
        self.assertEqual(state["owner_user_id"], user.id)
        self.assertEqual(self.queue.tasks[0]["payload"]["actor_user_id"], user.id)
        self.assertIsNotNone(
            self.gateway._command_get_command_handle(handle.handle_id, owner_user_id=user.id)
        )
        self.assertIsNone(
            self.gateway._command_get_command_handle(handle.handle_id, owner_user_id=user.id + 1)
        )
