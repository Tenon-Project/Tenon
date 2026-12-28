"""插件委托执行的安全边界测试。

验证 Agent 发起的系统操作必须经宿主审批门控：请求幂等、载荷变更被拒绝、
未审批或非本人不能绑定、二次验证由宿主校验、审批作用域退出后上下文复位。
"""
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
    """审批委托执行链路的越权与状态机回归测试。"""

    def _identity(self, user_id=None):
        """构造插件调用身份，默认以管理员为最终用户。"""
        return PluginInvocationIdentity(
            caller_plugin_id="agent-core",
            final_user_id=self.admin_user.id if user_id is None else user_id,
            project_ids=(),
            invocation_id="agent-approval-request-1",
            source="websocket",
        )

    @staticmethod
    def _grants():
        """返回审批委托服务授权的三个系统操作。"""
        return tuple(
            SystemOperationGrant("approval_execution", operation, "approve exact Agent operation")
            for operation in ("execution.request", "execution.decide", "execution.bind")
        )

    @staticmethod
    def _request(command="systemctl restart sm-agent", *, requires_step_up=False):
        """构造一次待审批的 Agent 系统操作请求。"""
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
        """构造仅注册审批委托服务的系统服务分发器。"""
        return SystemServiceDispatcher(SystemServiceRegistry((APPROVAL_EXECUTION_PLUGIN_SERVICE,)))

    def _create(self, request=None):
        """发起审批请求并返回委托结果，跳过线下票据签发。"""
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
        """按审批 id 读取 Guard 确认记录。"""
        return GuardConfirmation.objects.get(id=approval_id)

    def test_request_is_host_owned_idempotent_and_rejects_changed_payload(self):
        """审批请求由宿主归属、重复请求幂等，且拒绝载荷变更。"""
        first = self._create()
        replay = self._create()

        # 相同幂等键的两次请求必须复用同一条审批记录。
        self.assertEqual(first.approval_id, replay.approval_id)
        stored = self._confirmation(first.approval_id)
        self.assertEqual(stored.kind_id, "plugin.delegated.execute")
        self.assertEqual(stored.status, "challenged")
        context = stored.payload["schema_payload"]
        self.assertEqual(stored.payload["plugin_id"], "install-repair-agent")
        self.assertEqual(context["caller_plugin_id"], "agent-core")
        self.assertEqual(context["final_user_id"], self.admin_user.id)
        self.assertEqual(context["target_plugin_id"], "install-repair-agent")
        # 审计上下文不得落明文命令。
        self.assertNotIn("command", context)
        with self.assertRaises(PluginConflictError):
            self._create(self._request("journalctl -u sm-agent -n 100"))

    def test_pending_and_wrong_user_cannot_bind(self):
        """审批未通过或非本人时不得绑定执行作用域。"""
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
        """审批通过后绑定生效，退出作用域时宿主上下文必须复位。"""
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
        """二次验证由宿主校验，插件传入的布尔值不能绕过。"""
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
        """本人审批请求可以自行驳回，记录随之取消。"""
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
