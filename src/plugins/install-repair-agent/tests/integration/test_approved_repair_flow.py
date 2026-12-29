"""审批修复流程集成测试：宿主审批经真实 Hook 与节点服务落地执行。"""

from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.apps.plugin.approval_execution_service import APPROVAL_EXECUTION_PLUGIN_SERVICE
from src.apps.core.plugin_services.contracts import PluginInvocationIdentity, SystemOperationGrant
from src.apps.core.plugin_services.dispatcher import SystemServiceDispatcher
from src.apps.core.plugin_services.registry import SystemServiceRegistry
from src.apps.node_manager.models import NodeInstallTask, NodeRepairCommand
from src.apps.node_manager.plugin_services import NODE_INSTALL_PLUGIN_SERVICE
from src.apps.plugin.core.invocation import InvocationContextManager, create_invocation_context
from src.apps.plugin.core.registry import PluginRegistry
from backend.hooks import invoke_operation
from src.plugin_sdk.system.approval_execution import (
    ApprovalExecutionBindRequest,
    ApprovalExecutionDecisionRequest,
    ApprovalExecutionRequest,
    canonical_hook_payload,
)
from src.plugin_sdk.system.node_install import NodeInstallClient
from src.tests.base import BaseTestCase


@pytest.mark.integration
@pytest.mark.security
class ApprovedRepairFlowTests(BaseTestCase):
    """审批修复流程的端到端安全集成测试。"""

    @staticmethod
    def _approval_grants():
        """构造审批执行服务的三操作授权。"""
        return tuple(
            SystemOperationGrant("approval_execution", operation, "approve exact repair flow")
            for operation in ("execution.request", "execution.decide", "execution.bind")
        )

    def test_host_approval_flows_through_real_hook_and_node_service(self):
        """宿主审批请求/决定/绑定后经真实 Hook 派发节点修复命令。"""
        task = NodeInstallTask.objects.create(
            node=self.create_node(name="approved-repair-flow-node"),
            initiator=self.admin_user,
            status=NodeInstallTask.Status.FAILED,
        )
        payload = {
            "operation_id": "execute_ssh_command",
            "args": {
                "task_id": task.task_id,
                "command": "systemctl restart sm-agent",
                "idempotency_key": "agent-repair-flow-1",
            },
        }
        approval_identity = PluginInvocationIdentity(
            caller_plugin_id="agent-core", final_user_id=self.admin_user.id, project_ids=(),
            invocation_id="approved-repair-flow", source="websocket",
        )
        approval_dispatcher = SystemServiceDispatcher(
            SystemServiceRegistry((APPROVAL_EXECUTION_PLUGIN_SERVICE,))
        )
        decision = approval_dispatcher.dispatch(
            approval_identity, self._approval_grants(), "approval_execution", "execution.request",
            ApprovalExecutionRequest(
                run_id="run-flow-1", tool_call_id="call-flow-1", tool_name="write_operation_module",
                target_plugin_id="install-repair-agent", hook_name="invoke_operation",
                operation_id="execute_ssh_command", hook_payload_json=canonical_hook_payload(payload),
                system_service="node_install", system_operation="repair_command.execute",
                requires_step_up=False,
            ),
        )
        approval_dispatcher.dispatch(
            approval_identity, self._approval_grants(), "approval_execution", "execution.decide",
            ApprovalExecutionDecisionRequest(decision.approval_id, True),
        )
        scope = approval_dispatcher.dispatch(
            approval_identity, self._approval_grants(), "approval_execution", "execution.bind",
            ApprovalExecutionBindRequest(decision.approval_id),
        )

        node_dispatcher = SystemServiceDispatcher(SystemServiceRegistry((NODE_INSTALL_PLUGIN_SERVICE,)))
        node_grants = (
            SystemOperationGrant("node_install", "repair_command.execute", "execute approved repair"),
        )

        class NodeGateway:
            """节点网关：以受信身份转发系统服务调用。"""

            def call_system(self, service, operation, request):
                """构造受信调用身份并派发节点安装服务。"""
                from src.apps.plugin.core.invocation import trusted_plugin_invocation_identity

                return node_dispatcher.dispatch(
                    trusted_plugin_invocation_identity("install-repair-agent"),
                    node_grants,
                    service,
                    operation,
                    request,
                )

        hook_context = SimpleNamespace(node_install=NodeInstallClient(NodeGateway()))
        # Isolate the mock registry without invalidating the real host manager's
        # existing singleton used by subsequent authenticated HTTP routes.
        with patch.object(PluginRegistry, "_instance", None):
            registry = PluginRegistry()
            registry._assert_cross_plugin_access = lambda *args, **kwargs: None
            registry._validate_call_payload = lambda *args, **kwargs: None
            registry._invoke_plugin_callable_sync = (
                lambda plugin_id, handler, *args, **kwargs: handler(hook_context, *args, **kwargs)
            )
            registry.register_plugin_hook("install-repair-agent", "invoke_operation", invoke_operation)
            parent = create_invocation_context(
                caller_plugin_id="system", target_plugin_id="agent-core", capability="plugin.websocket",
                callable_name="chat", actor_user_id=self.admin_user.id, request_id="approved-repair-flow",
            )
            with patch("src.apps.workers.task_queue.TaskQueue.enqueue", return_value="worker-flow-1"):
                with self.captureOnCommitCallbacks(execute=True), InvocationContextManager(parent), scope:
                    result = registry.trigger_plugin_hook(
                        "agent-core", "install-repair-agent", "invoke_operation", payload,
                    )

        self.assertTrue(result["success"])
        command = NodeRepairCommand.objects.get(task=task)
        self.assertEqual(result["result"]["request_id"], command.request_id)
        from src.apps.plugin.guard_delegation import delegation_consumed_at

        self.assertIsNotNone(delegation_consumed_at(decision.approval_id))
        self.assertEqual(command.command, "systemctl restart sm-agent")
