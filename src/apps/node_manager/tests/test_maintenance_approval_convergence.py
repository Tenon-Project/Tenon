"""维护窗口审批拒绝/过期自动收敛回归测试。

背景：维护窗口进入 ``WAITING_APPROVAL`` 后属于 ``ACTIVE_STATUSES``，会
阻止节点新任务。审批被拒绝（``ApprovalService.reject``）或审批请求超时
（``expire_stale_requests``）时，原先没有任何链路把窗口带出该状态，节点
最长会被阻断维护时长上限（7 天）。收敛链：

- reject / expire → ``on_approval_denied`` hook → 各业务对象置终态；
- 窗口侧 ``expire_due`` 在窗口自身期限到期时兜底收敛 WAITING_APPROVAL；
- drain 失败的 FAILED 窗口按既有契约继续阻止调度，须人工 exit() 处理。
"""
from __future__ import annotations

import uuid
from datetime import timedelta
from unittest.mock import patch

from django.utils import timezone

from src.tests.base import BaseTestCase


class MaintenanceApprovalConvergenceTests(BaseTestCase):
    """审批终止后业务对象必须离开等待审批态，节点恢复可调度。"""

    def _create_node(self, name: str):
        node = self.create_node(name=name)
        from src.apps.node_manager.models import Node_BaseInfo

        Node_BaseInfo.objects.create(node=node, online=True)
        return node

    def _approval_service(self):
        from src.apps.core.approval.services.approval_service import ApprovalService

        return ApprovalService()

    def _assign_reviewer(self, request, reviewer_id: int) -> None:
        """给审批请求指派审批人（与 create_request 内部一致）。"""
        from src.apps.core.approval.models import ApprovalReviewer

        ApprovalReviewer.objects.create(request=request, reviewer_id=reviewer_id)

    def _maintenance_window_audit_count(self, window_id: str) -> int:
        """窗口审计落库条数（审计写入按 idempotency_key 幂等去重）。"""
        from src.apps.audit.models import AuditExtension

        return AuditExtension.objects.filter(
            target_type="node_maintenance_window",
            target_id=str(window_id),
        ).count()

    # -- 1. 审批拒绝 → 窗口自动取消，节点恢复调度 --

    def test_rejected_window_approve_cancels_window_and_node_schedulable(self):
        node = self._create_node("conv-reject-window-node")
        window, request_id = self._create_waiting_window(node, hours=3)

        with self.captureOnCommitCallbacks(execute=True):
            self._approval_service().reject(str(request_id), reviewer_id=self.regular_user.id, note="拒绝")

        window.refresh_from_db()
        from src.apps.node_manager.models import NodeMaintenanceWindow
        from src.apps.node_manager.services.maintenance_mode import NodeMaintenanceModeService

        self.assertEqual(window.status, NodeMaintenanceWindow.Status.CANCELLED)
        self.assertEqual(window.error_code, "APPROVAL_REJECTED")
        self.assertIsNotNone(window.completed_at)
        self.assertTrue(NodeMaintenanceModeService.is_node_schedulable(str(node.uuid)))
        self.assertEqual(self._maintenance_window_audit_count(window.window_id), 1)

    # -- 2. 审批过期清扫 → 窗口自动取消 --

    def test_pending_approval_never_expires_on_its_own(self):
        """审批请求不再自动过期：长时间挂起仍保持 pending，窗口继续等待。

        产品裁决 2026-11-16 废除了审批过期语义（模型已删 ``expires_at``，
        也没有 ``expired`` 终态）。窗口侧的到期兜底由 ``expire_due`` 按窗口
        自身的 ``expires_at`` 处理，见下一个用例。
        """
        from src.apps.core.approval.models import ApprovalRequest, ApprovalStatus
        from src.apps.node_manager.models import NodeMaintenanceWindow

        node = self._create_node("conv-expire-window-node")
        window, request_id = self._create_waiting_window(node, hours=3)

        # 把创建时间前推到远超任何历史过期阈值的位置。
        ApprovalRequest.objects.filter(uuid=request_id).update(
            created_at=timezone.now() - timedelta(days=365),
        )

        request = ApprovalRequest.objects.get(uuid=request_id)
        window.refresh_from_db()

        self.assertEqual(request.status, ApprovalStatus.PENDING)
        self.assertEqual(window.status, NodeMaintenanceWindow.Status.WAITING_APPROVAL)

    # -- 3. 幂等：非等待审批态的收敛调用直接 no-op --

    def test_on_approval_denied_is_idempotent_for_non_waiting_window(self):
        from src.apps.node_manager.models import NodeMaintenanceWindow
        from src.apps.node_manager.services.maintenance_mode import NodeMaintenanceModeService

        node = self._create_node("conv-idempotent-window-node")
        window = NodeMaintenanceWindow.objects.create(
            node=node, requested_by=self.admin_user, reason="已完成维护",
            task_strategy="block_only",
            idempotency_key="conv-idempotent-20261116",
            status=NodeMaintenanceWindow.Status.COMPLETED,
            expires_at=timezone.now() - timedelta(hours=1),
        )
        self.assertIsNone(NodeMaintenanceModeService.on_approval_denied(str(window.window_id)))
        window.refresh_from_db()
        self.assertEqual(window.status, NodeMaintenanceWindow.Status.COMPLETED)
        self.assertEqual(self._maintenance_window_audit_count(window.window_id), 0)

    def test_double_reject_does_not_reconverge(self):
        from src.apps.node_manager.models import NodeMaintenanceWindow

        node = self._create_node("conv-double-reject-node")
        window, request_id = self._create_waiting_window(node, hours=3)
        service = self._approval_service()
        with self.captureOnCommitCallbacks(execute=True):
            service.reject(str(request_id), reviewer_id=self.regular_user.id)
            service.reject(str(request_id), reviewer_id=self.regular_user.id)

        window.refresh_from_db()
        self.assertEqual(window.status, NodeMaintenanceWindow.Status.CANCELLED)
        self.assertEqual(self._maintenance_window_audit_count(window.window_id), 1)

    # -- 4. 窗口侧到期兜底（审批行已消失也收敛） --

    def test_expire_due_cancels_overdue_waiting_window(self):
        from src.apps.node_manager.services.maintenance_mode import NodeMaintenanceModeService

        node = self._create_node("conv-overdue-window-node")
        window = self._create_waiting_window_no_request(node, overdue=True)

        changed = NodeMaintenanceModeService.expire_due()

        window.refresh_from_db()
        from src.apps.node_manager.models import NodeMaintenanceWindow

        self.assertEqual(changed, 1)
        self.assertEqual(window.status, NodeMaintenanceWindow.Status.CANCELLED)
        self.assertEqual(window.error_code, "APPROVAL_EXPIRED")
        self.assertTrue(NodeMaintenanceModeService.is_node_schedulable(str(node.uuid)))

    def test_expire_due_covers_draining_and_waiting_together(self):
        from src.apps.node_manager.models import NodeMaintenanceWindow
        from src.apps.node_manager.services.maintenance_mode import NodeMaintenanceModeService

        node_drain = self._create_node("conv-together-drain-node")
        node_wait = self._create_node("conv-together-wait-node")
        draining = NodeMaintenanceWindow.objects.create(
            node=node_drain, requested_by=self.admin_user, reason="排空中",
            task_strategy="drain", idempotency_key="conv-together-drain-20261116",
            status=NodeMaintenanceWindow.Status.DRAINING,
            expires_at=timezone.now() - timedelta(minutes=5),
        )
        waiting = NodeMaintenanceWindow.objects.create(
            node=node_wait, requested_by=self.admin_user, reason="等待审批",
            task_strategy="block_only", idempotency_key="conv-together-wait-20261116",
            status=NodeMaintenanceWindow.Status.WAITING_APPROVAL,
            expires_at=timezone.now() - timedelta(minutes=5),
        )
        with patch("src.apps.node_manager.services.maintenance_mode.MaintenanceHookService.execute", return_value=()):
            changed = NodeMaintenanceModeService.expire_due()

        draining.refresh_from_db()
        waiting.refresh_from_db()
        self.assertEqual(changed, 2)
        self.assertEqual(draining.status, NodeMaintenanceWindow.Status.EXPIRED)
        self.assertEqual(waiting.status, NodeMaintenanceWindow.Status.CANCELLED)

    # -- 5. FAILED drain 窗口按既有契约继续阻止（回归锚点） --

    def test_failed_drain_window_still_blocks_and_is_not_reclaimed(self):
        from src.apps.node_manager.models import NodeMaintenanceWindow
        from src.apps.node_manager.services.maintenance_mode import NodeMaintenanceModeService

        node = self._create_node("conv-failed-drain-node")
        window = NodeMaintenanceWindow.objects.create(
            node=node, requested_by=self.admin_user, reason="排空失败",
            task_strategy="drain", idempotency_key="conv-failed-20261116",
            status=NodeMaintenanceWindow.Status.FAILED, error_code="DRAIN_STATUS_FAILED",
            expires_at=timezone.now() - timedelta(minutes=5),
        )

        with patch("src.apps.node_manager.services.maintenance_mode.MaintenanceHookService.execute", return_value=()):
            changed = NodeMaintenanceModeService.expire_due()

        window.refresh_from_db()
        self.assertEqual(changed, 0)
        self.assertEqual(window.status, NodeMaintenanceWindow.Status.FAILED)
        self.assertFalse(NodeMaintenanceModeService.is_node_schedulable(str(node.uuid)))

    # -- 6. node_maintenance 任务审批拒绝 → 任务取消 --

    def test_rejected_maintenance_operation_is_cancelled(self):
        from src.apps.node_manager.models import NodeMaintenanceOperation
        from src.apps.core.approval.models import ApprovalRequest

        node = self._create_node("conv-reject-operation-node")
        operation = NodeMaintenanceOperation.objects.create(
            node=node, requested_by=self.admin_user, operation="clean_package_cache",
            idempotency_key="conv-reject-op-20261116", risk_level="high",
            status=NodeMaintenanceOperation.Status.WAITING_APPROVAL,
        )
        request = ApprovalRequest.objects.create(
            subject_type="node_maintenance", subject_id=str(operation.operation_id),
            requester_id=self.admin_user.id, status="pending",
            required_reviewers=1, execution_task_uuid=str(operation.operation_id),
        )
        self._assign_reviewer(request, self.regular_user.id)

        with self.captureOnCommitCallbacks(execute=True):
            self._approval_service().reject(str(request.uuid), reviewer_id=self.regular_user.id)

        operation.refresh_from_db()
        self.assertEqual(operation.status, NodeMaintenanceOperation.Status.CANCELLED)
        self.assertEqual(operation.error_code, "APPROVAL_REJECTED")

    # -- 7. node_system_management 操作审批拒绝 → FAILED 终态 --

    def test_rejected_system_management_operation_is_cancelled(self):
        from src.apps.node_manager.models import NodeSystemManagementOperation
        from src.apps.core.approval.models import ApprovalRequest

        node = self._create_node("conv-reject-sysmgmt-node")
        item = NodeSystemManagementOperation.objects.create(
            node=node, requested_by=self.admin_user, operation="restart_service",
            idempotency_key="conv-reject-sysmgmt-20261116", domain="service",
            request_payload={}, preview={}, result={},
            status=NodeSystemManagementOperation.Status.WAITING_APPROVAL,
        )
        request = ApprovalRequest.objects.create(
            subject_type="node_system_management", subject_id=str(item.operation_id),
            requester_id=self.admin_user.id, status="pending",
            required_reviewers=1, execution_task_uuid=str(item.operation_id),
        )
        self._assign_reviewer(request, self.regular_user.id)

        with self.captureOnCommitCallbacks(execute=True):
            self._approval_service().reject(str(request.uuid), reviewer_id=self.regular_user.id)

        item.refresh_from_db()
        self.assertEqual(item.status, NodeSystemManagementOperation.Status.FAILED)
        self.assertEqual(item.error_code, "APPROVAL_REJECTED")

    # -- helpers --

    def _create_waiting_window(self, node, hours: int = 3):
        """真实走 enter() 建窗口并停在等待审批；补一条 PENDING 审批行。"""
        from src.apps.node_manager.services.maintenance_mode import (
            MaintenanceModeRequest,
            NodeMaintenanceModeService,
        )

        approval_tag = uuid.uuid4()
        with patch(
            "src.apps.core.approval.services.approval_service.ApprovalService.create_request",
            return_value={"uuid": str(approval_tag)},
        ):
            window = NodeMaintenanceModeService.enter(
                MaintenanceModeRequest(
                    node_uuid=str(node.uuid),
                    reason="收敛测试维护",
                    idempotency_key=f"conv-{uuid.uuid4().hex[:10]}",
                    expires_at=timezone.now() + timedelta(hours=hours),
                    task_strategy="block_only",
                ),
                actor=self.admin_user,
            )
        request, created = self._create_approval_row(
            subject_type="node_maintenance_window",
            subject_id=str(window.window_id),
            approval_tag=approval_tag,
            with_reviewer=self.regular_user.id,
        )
        self.assertTrue(created)
        return window, request.uuid

    def _create_waiting_window_no_request(self, node, overdue: bool = False):
        """直接造窗口（不挂审批行），模拟审批行被删除/状态分裂场景。"""
        from src.apps.node_manager.models import NodeMaintenanceWindow

        expires = timezone.now() - timedelta(minutes=5) if overdue else timezone.now() + timedelta(hours=2)
        return NodeMaintenanceWindow.objects.create(
            node=node, requested_by=self.admin_user, reason="等待审批维护",
            task_strategy="block_only",
            idempotency_key=f"conv-direct-{uuid.uuid4().hex[:10]}",
            status=NodeMaintenanceWindow.Status.WAITING_APPROVAL,
            expires_at=expires,
        )

    def _create_approval_row(self, *, subject_type: str, subject_id: str, approval_tag,
                             with_reviewer=None, status: str = "pending"):
        """造审批行。

        审批请求不再自动过期（产品裁决 2026-11-16），模型已删除
        ``expires_at`` 列，因此这里不再接受过期时间参数。
        """
        from src.apps.core.approval.models import ApprovalRequest

        request = ApprovalRequest.objects.create(
            uuid=approval_tag,
            subject_type=subject_type,
            subject_id=subject_id,
            requester_id=self.admin_user.id,
            status=status,
            required_reviewers=1,
            execution_task_uuid=subject_id,
            pending_context="{}",
        )
        if with_reviewer is not None:
            self._assign_reviewer(request, with_reviewer)
        return request, True


if __name__ == "__main__":
    import unittest

    unittest.main()
