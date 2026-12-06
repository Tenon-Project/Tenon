"""节点系统管理接入 Guard 的集成测试。"""
from __future__ import annotations

from unittest.mock import patch

from src.apps.node_manager.models import (
    Node_BaseInfo,
    NodeSystemManagementOperation,
    NodeSystemManagementProfile,
)
from src.apps.node_manager.services.system_management import (
    ManagementRequest,
    NodeSystemManagementService,
)
from src.tests.base import BaseTestCase


class _FakeNodeCommandBus:
    """记录节点命令，不依赖真实 WebSocket。"""

    def __init__(self) -> None:
        self.channel_messages: list[object] = []
        self.control_messages: list[object] = []

    def send_channel_message_sync(self, message) -> None:
        """记录下行命令。"""
        self.channel_messages.append(message)

    def send_control_message_sync(self, message) -> None:
        """记录控制消息。"""
        self.control_messages.append(message)


class NodeSystemManagementGuardTests(BaseTestCase):
    def test_connection_risk_operation_waits_for_guard_and_executes_after_confirm(self):
        from src.apps.core.guard.models import GuardConfirmation
        from src.apps.core.guard.services import dispatch as guard_dispatch
        from src.apps.core.guard.services.entry import GuardEntry

        node = self.create_node(name="guard-system-management-node")
        node.safe_flags = {
            "system_service_management": True,
            "system_firewall_management": True,
        }
        node.save(update_fields=["safe_flags"])
        Node_BaseInfo.objects.create(node=node, online=True)
        NodeSystemManagementProfile.objects.create(
            node=node,
            platform="linux",
            distribution="Ubuntu",
            service_backend="systemd",
            firewall_backend="ufw",
            service_operations=["list", "stop"],
            firewall_capabilities=["list", "preview"],
        )
        fake_bus = _FakeNodeCommandBus()
        with (
            patch(
                "src.apps.node_manager.services.system_management.default_node_command_bus",
                fake_bus,
            ),
            patch(
                "src.apps.core.guard.confirm.offline.issue_ticket",
                lambda **_kwargs: "guard-system-management-ticket",
            ),
        ):
            operation = NodeSystemManagementService.create(
                node=node,
                actor=self.admin_user,
                request=ManagementRequest(
                    domain="service",
                    operation="stop",
                    resource_id="nginx.service",
                    service_ids=(),
                    rule=None,
                    preview_operation="stop",
                    idempotency_key="guard-system-management-1",
                ),
            )

            self.assertEqual(
                operation.status,
                NodeSystemManagementOperation.Status.WAITING_APPROVAL,
            )
            self.assertIsNotNone(operation.approval_request_id)
            confirmation = GuardConfirmation.objects.get(
                id=operation.approval_request_id,
            )
            self.assertEqual(confirmation.kind_id, "node.system.manage")
            self.assertEqual(confirmation.owner_user_id, self.admin_user.id)
            self.assertEqual(fake_bus.channel_messages, [])

            GuardEntry().confirm(
                str(confirmation.id),
                actor_user_id=self.admin_user.id,
                phrase="manage",
                step_up_method="totp",
            )
            from datetime import timedelta

            from django.utils import timezone

            from src.apps.core.guard.models import GuardConfirmation, GuardOutbox

            past = timezone.now() - timedelta(seconds=1)
            GuardConfirmation.objects.filter(id=confirmation.id).update(cooldown_until=past)
            GuardOutbox.objects.update(next_attempt_at=past)
            guard_dispatch.dispatch_due(limit=10)

        operation.refresh_from_db()
        self.assertEqual(operation.status, NodeSystemManagementOperation.Status.SENT)
        self.assertTrue(fake_bus.channel_messages)
        self.assertIsNotNone(operation.sent_at)

        NodeSystemManagementService.handle_result(
            str(node.uuid),
            {
                "request_id": str(operation.operation_id),
                "ok": True,
                "operation": "stop",
            },
        )
        confirmation.refresh_from_db()
        self.assertEqual(confirmation.status, "succeeded")

    def test_cancelled_confirmation_converges_operation_to_failed(self):
        """取消确认后，等待中的系统管理操作由终态任务收敛为失败。"""
        from src.apps.core.guard.models import GuardConfirmation
        from src.apps.core.guard.services import dispatch as guard_dispatch
        from src.apps.core.guard.services.entry import GuardEntry

        node = self.create_node(name="guard-system-management-cancel-node")
        node.safe_flags = {
            "system_service_management": True,
            "system_firewall_management": True,
        }
        node.save(update_fields=["safe_flags"])
        Node_BaseInfo.objects.create(node=node, online=True)
        NodeSystemManagementProfile.objects.create(
            node=node,
            platform="linux",
            distribution="Ubuntu",
            service_backend="systemd",
            firewall_backend="ufw",
            service_operations=["list", "stop"],
            firewall_capabilities=["list", "preview"],
        )
        with (
            patch(
                "src.apps.node_manager.services.system_management.default_node_command_bus",
                _FakeNodeCommandBus(),
            ),
            patch(
                "src.apps.core.guard.confirm.offline.issue_ticket",
                lambda **_kwargs: "guard-system-management-ticket",
            ),
        ):
            operation = NodeSystemManagementService.create(
                node=node,
                actor=self.admin_user,
                request=ManagementRequest(
                    domain="service",
                    operation="stop",
                    resource_id="nginx.service",
                    service_ids=(),
                    rule=None,
                    preview_operation="stop",
                    idempotency_key="guard-system-management-cancel-1",
                ),
            )
            confirmation = GuardConfirmation.objects.get(
                id=operation.approval_request_id,
            )
            GuardEntry().cancel_confirmation(str(confirmation.id), self.admin_user.id)
            guard_dispatch.dispatch_due(limit=10)

        operation.refresh_from_db()
        self.assertEqual(operation.status, NodeSystemManagementOperation.Status.FAILED)
        self.assertEqual(operation.error_code, "guard_rejected")

    def test_invalidation_rejects_finished_operation(self):
        """已完成的操作不再具备审批有效性。"""
        from src.apps.node_manager.guard_handlers import NodeSystemManageGuard

        node = self.create_node(name="guard-system-management-invalidation-node")
        operation = NodeSystemManagementOperation.objects.create(
            node=node,
            requested_by=self.admin_user,
            idempotency_key="guard-system-management-invalidation-1",
            domain="service",
            operation="stop",
            status=NodeSystemManagementOperation.Status.FAILED,
        )

        verdict = NodeSystemManageGuard().invalidation(
            {"operation_id": str(operation.operation_id)},
        )

        self.assertFalse(verdict.valid)
        self.assertIn("operation_failed", verdict.reason)

