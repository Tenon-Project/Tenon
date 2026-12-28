"""节点安装修复命令的审批委托安全测试。

覆盖 Guard 审批被消费后修复命令才能执行、同一审批的精确重放保持幂等，
以及命令内容、目标操作、请求人身份与 schema 版本被篡改时一律拒绝。
"""

from __future__ import annotations

from unittest.mock import patch

import pytest

from src.apps.plugin.approval_execution_service import APPROVAL_EXECUTION_PLUGIN_SERVICE
from src.apps.core.guard.models import GuardConfirmation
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
    """审批委托链路：插件必须先取得审批，才能代为执行节点修复命令。"""

    def _approval_identity(self):
        """构造发起审批的一方（agent-core）的调用身份。"""
        return PluginInvocationIdentity(
            caller_plugin_id="agent-core",
            final_user_id=self.admin_user.id,
            project_ids=(),
            invocation_id="node-repair-approval",
            source="websocket",
        )

    def _target_identity(self, approval_id):
        """构造携带委托审批号的目标插件（install-repair-agent）调用身份。"""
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
        """返回本测试允许的审批执行操作授权集合。"""
        return tuple(
            SystemOperationGrant("approval_execution", operation, "approve exact repair")
            for operation in ("execution.request", "execution.decide")
        )

    def _create(self, task, command="systemctl restart sm-agent", key="agent-repair-idem-1"):
        """为指定修复任务创建一条待审批的执行请求。"""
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
        with patch(
            "src.apps.core.guard.confirm.offline.issue_ticket",
            lambda **_kwargs: "node-repair-approval-ticket",
        ):
            return dispatcher.dispatch(
                self._approval_identity(), self._grants(), "approval_execution", "execution.request", request,
            )

    def _approved(self, task, command="systemctl restart sm-agent", key="agent-repair-idem-1"):
        """创建审批并直接批准，返回审批号。"""
        created = self._create(task, command, key)
        SystemServiceDispatcher(SystemServiceRegistry((APPROVAL_EXECUTION_PLUGIN_SERVICE,))).dispatch(
            self._approval_identity(), self._grants(), "approval_execution", "execution.decide",
            ApprovalExecutionDecisionRequest(created.approval_id, True),
        )
        return created.approval_id

    def _failed_task(self):
        """构造一个处于失败状态的节点安装任务作为修复目标。"""
        return NodeInstallTask.objects.create(
            node=self.create_node(name="repair-delegation-node"),
            initiator=self.admin_user,
            status=NodeInstallTask.Status.FAILED,
        )

    @staticmethod
    def _tamper(approval_id, mutate) -> None:
        """篡改 Guard 行 payload 并按新内容重算摘要，模拟存储层被改写。"""
        from src.apps.core.guard.canonical import payload_hash

        row = GuardConfirmation.objects.get(id=approval_id)
        payload = dict(row.payload)
        mutate(payload)
        GuardConfirmation.objects.filter(id=approval_id).update(
            payload=payload,
            payload_hash=payload_hash(payload),
        )

    @patch("src.apps.workers.task_queue.TaskQueue.enqueue", return_value="worker-1")
    def test_approved_repair_consumes_in_same_transaction_and_exact_replay_is_idempotent(self, _enqueue):
        """已审批的修复命令在同一事务内消费审批，精确重放保持幂等。"""
        from src.apps.plugin.guard_delegation import delegation_consumed_at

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
        self.assertIsNotNone(delegation_consumed_at(approval_id))

    def test_changed_command_and_cross_operation_reuse_are_rejected(self):
        """审批后替换命令内容或跨操作复用同一审批均被拒绝。"""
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

    def test_unapproved_delegation_is_rejected(self):
        """审批未通过时委托执行被拒绝，且不落修复命令记录。"""
        task = self._failed_task()
        created = self._create(task)
        request = RepairCommandRequest(
            task_id=task.task_id,
            command="systemctl restart sm-agent",
            parameters=(),
            idempotency_key="agent-repair-idem-1",
        )
        with self.assertRaises(PluginPermissionError):
            execute_repair_command(self._target_identity(created.approval_id), request)
        self.assertFalse(NodeRepairCommand.objects.filter(task=task).exists())

    def test_cross_requester_and_schema_mismatch_are_rejected(self):
        """审批 payload 中请求人身份或 schema 版本被改写时拒绝执行。"""
        task = self._failed_task()
        approval_id = self._approved(task)
        request = RepairCommandRequest(
            task_id=task.task_id,
            command="systemctl restart sm-agent",
            parameters=(),
            idempotency_key="agent-repair-idem-1",
        )

        self._tamper(
            approval_id,
            lambda payload: (
                payload.update({"requester_user_id": 999999}),
                payload["schema_payload"].update({"final_user_id": 999999}),
            ),
        )
        with self.assertRaises(PluginPermissionError):
            execute_repair_command(self._target_identity(approval_id), request)

        self._tamper(approval_id, lambda payload: payload.update({"schema": 2}))
        with self.assertRaises(PluginPermissionError):
            execute_repair_command(self._target_identity(approval_id), request)

        self.assertFalse(NodeRepairCommand.objects.filter(task=task).exists())
