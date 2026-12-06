from __future__ import annotations

from unittest.mock import patch

import pytest

from src.apps.plugin.approval_execution_service import APPROVAL_EXECUTION_PLUGIN_SERVICE
from src.apps.core.guard.models import GuardConfirmation
from src.apps.core.plugin_services.contracts import PluginInvocationIdentity, SystemOperationGrant
from src.apps.core.plugin_services.dispatcher import SystemServiceDispatcher
from src.apps.core.plugin_services.registry import SystemServiceRegistry
from src.apps.plugin.core.invocation import get_current_approved_execution
from src.plugin_sdk.errors import PluginConflictError, PluginPermissionError
from src.plugin_sdk.system.approval_execution import (
    ApprovalExecutionBindRequest,
    ApprovalExecutionDecisionRequest,
    ApprovalExecutionRequest,
    canonical_hook_payload,
)
from src.tests.base import BaseTestCase


@pytest.mark.security
class ApprovalExecutionDelegationTests(BaseTestCase):
    def _identity(self, user_id=None):
        return PluginInvocationIdentity(
            caller_plugin_id="agent-core",
            final_user_id=self.admin_user.id if user_id is None else user_id,
            project_ids=(),
            invocation_id="agent-approval-request-1",
            source="websocket",
        )

    @staticmethod
    def _grants():
        return tuple(
            SystemOperationGrant("approval_execution", operation, "approve exact Agent operation")
            for operation in ("execution.request", "execution.decide", "execution.bind")
        )

    @staticmethod
    def _request(command="systemctl restart sm-agent", *, requires_step_up=False):
        payload = {
            "operation_id": "execute_ssh_command",
            "args": {
                "task_id": "task-1",
                "command": command,
                "idempotency_key": "agent-repair-idem-1",
            },
        }
        return ApprovalExecutionRequest(
            run_id="run-1",
            tool_call_id="call-1",
            tool_name="system_operation_module",
            target_plugin_id="install-repair-agent",
            hook_name="invoke_operation",
            operation_id="execute_ssh_command",
            hook_payload_json=canonical_hook_payload(payload),
            system_service="node_install",
            system_operation="repair_command.execute",
            requires_step_up=requires_step_up,
        )

    @staticmethod
    def _dispatcher():
        return SystemServiceDispatcher(SystemServiceRegistry((APPROVAL_EXECUTION_PLUGIN_SERVICE,)))

    def _create(self, request=None):
        with patch(
            "src.apps.core.guard.confirm.offline.issue_ticket",
            lambda **_kwargs: "plugin-approval-ticket",
        ):
            return self._dispatcher().dispatch(
                self._identity(), self._grants(), "approval_execution", "execution.request",
                request or self._request(),
            )

    @staticmethod
    def _confirmation(approval_id):
        return GuardConfirmation.objects.get(id=approval_id)

    def test_request_is_host_owned_idempotent_and_rejects_changed_payload(self):
        first = self._create()
        replay = self._create()

        self.assertEqual(first.approval_id, replay.approval_id)
        stored = self._confirmation(first.approval_id)
        self.assertEqual(stored.kind_id, "plugin.delegated.execute")
        self.assertEqual(stored.status, "challenged")
        context = stored.payload["schema_payload"]
        self.assertEqual(stored.payload["plugin_id"], "install-repair-agent")
        self.assertEqual(context["caller_plugin_id"], "agent-core")
        self.assertEqual(context["final_user_id"], self.admin_user.id)
        self.assertEqual(context["target_plugin_id"], "install-repair-agent")
        self.assertNotIn("command", context)
        with self.assertRaises(PluginConflictError):
            self._create(self._request("journalctl -u sm-agent -n 100"))

    def test_pending_and_wrong_user_cannot_bind(self):
        created = self._create()
        with self.assertRaises(PluginPermissionError):
            self._dispatcher().dispatch(
                self._identity(), self._grants(), "approval_execution", "execution.bind",
                ApprovalExecutionBindRequest(created.approval_id),
            )
        with self.assertRaises(PluginPermissionError):
            self._dispatcher().dispatch(
                self._identity(user_id=self.admin_user.id + 999), self._grants(),
                "approval_execution", "execution.decide",
                ApprovalExecutionDecisionRequest(created.approval_id, True),
            )

    def test_approved_scope_binds_and_resets_host_context(self):
        created = self._create()
        decided = self._dispatcher().dispatch(
            self._identity(), self._grants(), "approval_execution", "execution.decide",
            ApprovalExecutionDecisionRequest(created.approval_id, True),
        )
        self.assertEqual(decided.status, "approved")
        scope = self._dispatcher().dispatch(
            self._identity(), self._grants(), "approval_execution", "execution.bind",
            ApprovalExecutionBindRequest(created.approval_id),
        )

        self.assertIsNone(get_current_approved_execution())
        with scope:
            binding = get_current_approved_execution()
            self.assertEqual(binding.approval_id, created.approval_id)
            self.assertEqual(binding.system_operation, "repair_command.execute")
        self.assertIsNone(get_current_approved_execution())

    def test_step_up_is_verified_by_host_not_plugin_boolean(self):
        created = self._create(self._request(requires_step_up=True))
        with patch("src.apps.auth.services.two_factor.verify_two_factor", return_value=False) as verify:
            with self.assertRaises(PluginPermissionError, msg="二次验证失败必须阻断"):
                self._dispatcher().dispatch(
                    self._identity(), self._grants(), "approval_execution", "execution.decide",
                    ApprovalExecutionDecisionRequest(created.approval_id, True, "000000", "totp"),
                )
        verify.assert_called_once()

        with patch("src.apps.auth.services.two_factor.verify_two_factor", return_value=True):
            decided = self._dispatcher().dispatch(
                self._identity(), self._grants(), "approval_execution", "execution.decide",
                ApprovalExecutionDecisionRequest(created.approval_id, True, "123456", "totp"),
            )
        self.assertTrue(decided.step_up_verified)
        self.assertEqual(decided.status, "approved")

    def test_self_rejection_is_allowed_only_for_self_approval_request(self):
        created = self._create()
        decided = self._dispatcher().dispatch(
            self._identity(), self._grants(), "approval_execution", "execution.decide",
            ApprovalExecutionDecisionRequest(created.approval_id, False),
        )
        self.assertEqual(decided.status, "rejected")
        self.assertEqual(GuardConfirmation.objects.get(id=created.approval_id).status, "cancelled")

    def test_guard_approved_delegation_binds_without_legacy_approval_row(self):
        """Guard 已批准后 bind 成功，绑定上下文来自 Guard 记录。"""
        from src.apps.plugin.guard_delegation import resolve_approved_delegation

        created = self._create()
        self._dispatcher().dispatch(
            self._identity(), self._grants(), "approval_execution", "execution.decide",
            ApprovalExecutionDecisionRequest(created.approval_id, True),
        )
        binding = resolve_approved_delegation(created.approval_id)
        self.assertIsNotNone(binding)
        self.assertEqual(binding["system_operation"], "repair_command.execute")
        self._dispatcher().dispatch(
            self._identity(), self._grants(), "approval_execution", "execution.bind",
            ApprovalExecutionBindRequest(created.approval_id),
        )
