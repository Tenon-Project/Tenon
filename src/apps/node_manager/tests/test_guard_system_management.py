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


class _FakeSystemMgmtRpc:
    """记录通过 gRPC 发送的系统管理操作。"""

    def __init__(self) -> None:
        """初始化调用记录列表。"""
        self.calls: list[tuple[str, dict]] = []

    def apply_management_operation(self, node_uuid: str, payload: dict, *, actor_user_id=None) -> dict:
        """记录一次系统管理操作调用并返回成功结果。"""
        self.calls.append((node_uuid, dict(payload)))
        return {"ok": True}


class NodeSystemManagementGuardTests(BaseTestCase):
    """节点系统管理接入 Guard 的集成测试：审批等待、取消收敛与失效校验。"""

    def test_connection_risk_operation_waits_for_guard_and_executes_after_confirm(self):
        """连接风险类系统管理操作先进入等待审批态，确认后才下发执行。"""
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
        fake_rpc = _FakeSystemMgmtRpc()
        with (
            patch(
                "src.apps.node_manager.services.system_management.default_system_management_rpc",
                fake_rpc,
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
            self.assertEqual(fake_rpc.calls, [])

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
        self.assertTrue(fake_rpc.calls)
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
                "src.apps.node_manager.services.system_management.default_system_management_rpc",
                _FakeSystemMgmtRpc(),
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

