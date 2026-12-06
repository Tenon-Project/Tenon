from __future__ import annotations

from unittest.mock import patch

import pytest

from src.apps.core.approval.models import ApprovalRequest
from src.apps.core.approval.plugin_services import APPROVAL_EXECUTION_PLUGIN_SERVICE
from src.apps.core.plugin_services.contracts import PluginInvocationIdentity, SystemOperationGrant
from src.apps.core.plugin_services.dispatcher import SystemServiceDispatcher
from src.apps.core.plugin_services.registry import SystemServiceRegistry
from src.apps.node_manager.models import NodeInstallTask, NodeRepairCommand
from src.apps.node_manager.services.node_installer.plugin_service import (
    attach_repair_session,
    execute_repair_command,
)
from src.plugin_sdk.errors import PluginPermissionError
from src.plugin_sdk.system.approval_execution import (
    ApprovalExecutionDecisionRequest,
    ApprovalExecutionRequest,
    canonical_hook_payload,
)
from src.plugin_sdk.system.node_install import RepairCommandRequest, RepairSessionRequest
from src.tests.base import BaseTestCase


@pytest.mark.security
class NodeInstallApprovalDelegationTests(BaseTestCase):
    def _approval_identity(self):
        return PluginInvocationIdentity(
            caller_plugin_id="agent-core",
            final_user_id=self.admin_user.id,
            project_ids=(),
            invocation_id="node-repair-approval",
            source="websocket",
        )

    def _target_identity(self, approval_id):
        return PluginInvocationIdentity(
            caller_plugin_id="install-repair-agent",
            final_user_id=self.admin_user.id,
            project_ids=(),
            invocation_id="node-repair-hook",
            source="event",
            delegation_id=approval_id,
        )

    @staticmethod
    def _grants():
        return tuple(
            SystemOperationGrant("approval_execution", operation, "approve exact repair")
            for operation in ("execution.request", "execution.decide")
        )

    def _approved(self, task, command="systemctl restart sm-agent", key="agent-repair-idem-1"):
        payload = {
            "operation_id": "execute_ssh_command",
            "args": {"task_id": task.task_id, "command": command, "idempotency_key": key},
        }
        request = ApprovalExecutionRequest(
            run_id="run-1",
            tool_call_id="call-1",
            tool_name="write_operation_module",
            target_plugin_id="install-repair-agent",
            hook_name="invoke_operation",
            operation_id="execute_ssh_command",
            hook_payload_json=canonical_hook_payload(payload),
            system_service="node_install",
            system_operation="repair_command.execute",
            requires_step_up=False,
        )
        dispatcher = SystemServiceDispatcher(SystemServiceRegistry((APPROVAL_EXECUTION_PLUGIN_SERVICE,)))
        created = dispatcher.dispatch(
            self._approval_identity(), self._grants(), "approval_execution", "execution.request", request,
        )
        dispatcher.dispatch(
            self._approval_identity(), self._grants(), "approval_execution", "execution.decide",
            ApprovalExecutionDecisionRequest(created.approval_id, True),
        )
        return created.approval_id

    def _failed_task(self):
        return NodeInstallTask.objects.create(
            node=self.create_node(name="repair-delegation-node"),
            initiator=self.admin_user,
            status=NodeInstallTask.Status.FAILED,
        )

    @patch("src.apps.workers.task_queue.TaskQueue.enqueue", return_value="worker-1")
    def test_approved_repair_consumes_in_same_transaction_and_exact_replay_is_idempotent(self, _enqueue):
        task = self._failed_task()
        approval_id = self._approved(task)
        request = RepairCommandRequest(
            task_id=task.task_id,
            command="systemctl restart sm-agent",
            parameters=(),
            idempotency_key="agent-repair-idem-1",
        )
        with self.captureOnCommitCallbacks(execute=True):
            first = execute_repair_command(self._target_identity(approval_id), request)
        replay = execute_repair_command(self._target_identity(approval_id), request)

        self.assertEqual(first.request_id, replay.request_id)
        self.assertEqual(NodeRepairCommand.objects.filter(task=task).count(), 1)
        self.assertIsNotNone(ApprovalRequest.objects.get(uuid=approval_id).resumed_at)

    def test_changed_command_and_cross_operation_reuse_are_rejected(self):
        task = self._failed_task()
        approval_id = self._approved(task)
        identity = self._target_identity(approval_id)
        original = RepairCommandRequest(
            task_id=task.task_id,
            command="systemctl restart sm-agent",
            parameters=(),
            idempotency_key="agent-repair-idem-1",
        )
        with patch("src.apps.workers.task_queue.TaskQueue.enqueue", return_value="worker-1"):
            with self.captureOnCommitCallbacks(execute=True):
                execute_repair_command(identity, original)

        with self.assertRaises(PluginPermissionError):
            execute_repair_command(identity, RepairCommandRequest(
                task_id=task.task_id,
                command="journalctl -u sm-agent -n 100",
                parameters=(),
                idempotency_key="agent-repair-idem-1",
            ))
        with self.assertRaises(PluginPermissionError):
            attach_repair_session(identity, RepairSessionRequest(
                task_id=task.task_id,
                request_id="repair-session-1",
                idempotency_key="agent-repair-session-1",
                expected_task_version=0,
            ))
