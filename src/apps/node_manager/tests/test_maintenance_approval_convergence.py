"""维护窗口审批拒绝/过期自动收敛回归测试。

背景：维护窗口进入 ``WAITING_APPROVAL`` 后属于 ``ACTIVE_STATUSES``，会
阻止节点新任务。Guard 确认被取消或过期时，原先没有任何链路把窗口带出
该状态，节点最长会被阻断维护时长上限（7 天）。收敛链：

- 确认取消 / 过期 → Guard 终态收敛 → 各业务对象置终态；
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
        """创建在线测试节点（含 Node_BaseInfo）并返回节点对象。"""
        node = self.create_node(name=name)
        from src.apps.node_manager.models import Node_BaseInfo

        Node_BaseInfo.objects.create(node=node, online=True)
        return node

    def _maintenance_window_audit_count(self, window_id: str) -> int:
        """窗口审计落库条数（审计写入按 idempotency_key 幂等去重）。"""
        from src.apps.audit.models import AuditExtension

        return AuditExtension.objects.filter(
            target_type="node_maintenance_window",
            target_id=str(window_id),
        ).count()

    # -- 1. 审批拒绝 → 窗口自动取消，节点恢复调度 --

    def test_rejected_window_approve_cancels_window_and_node_schedulable(self):
        """Guard 确认取消后窗口自动收敛为 CANCELLED（guard_rejected），节点恢复可调度且审计仅一条。"""
        node = self._create_node("conv-reject-window-node")
        window, confirmation_id = self._create_waiting_window(node, hours=3)

        with self.captureOnCommitCallbacks(execute=True):
            from src.apps.core.guard.services import dispatch as guard_dispatch
            from src.apps.core.guard.services.entry import GuardEntry

            GuardEntry().cancel_confirmation(
                str(confirmation_id),
                self.admin_user.id,
            )
            guard_dispatch.dispatch_due(limit=5)

        window.refresh_from_db()
        from src.apps.node_manager.models import NodeMaintenanceWindow
        from src.apps.node_manager.services.maintenance_mode import NodeMaintenanceModeService

        self.assertEqual(window.status, NodeMaintenanceWindow.Status.CANCELLED)
        self.assertEqual(window.error_code, "guard_rejected")
        self.assertIsNotNone(window.completed_at)
        self.assertTrue(NodeMaintenanceModeService.is_node_schedulable(str(node.uuid)))
        self.assertEqual(self._maintenance_window_audit_count(window.window_id), 1)

    # -- 2. 异步确认不过期 → 窗口保持等待 --

    def test_pending_async_confirmation_does_not_expire_window(self):
        """异步确认单不随 TTL 过期，维护窗口保持等待人工确认。"""
        from src.apps.core.guard.models import GuardConfirmation
        from src.apps.core.guard.services import dispatch as guard_dispatch
        from src.apps.core.guard.tasks import run_confirmation_expiry_sweep
        from src.apps.node_manager.models import NodeMaintenanceWindow

        node = self._create_node("conv-expire-window-node")
        window, confirmation_id = self._create_waiting_window(node, hours=3)
        GuardConfirmation.objects.filter(id=confirmation_id).update(
            challenge_expires_at=timezone.now() - timedelta(seconds=1),
        )

        result = run_confirmation_expiry_sweep()
        guard_dispatch.dispatch_due(limit=5)

        window.refresh_from_db()
        self.assertEqual(result["expired"], 0)
        self.assertEqual(window.status, NodeMaintenanceWindow.Status.WAITING_APPROVAL)

    # -- 3. 幂等：非等待审批态的收敛调用直接 no-op --

    def test_on_approval_denied_is_idempotent_for_non_waiting_window(self):
        """非等待审批态窗口调用收敛入口为 no-op，状态与审计均不变。"""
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

    def test_double_cancel_does_not_reconverge(self):
        """重复取消确认第二次抛 GuardDenied，窗口不重复收敛且审计仍仅一条。"""
        from src.apps.core.guard.contracts import GuardDenied
        from src.apps.core.guard.services import dispatch as guard_dispatch
        from src.apps.core.guard.services.entry import GuardEntry
        from src.apps.node_manager.models import NodeMaintenanceWindow

        node = self._create_node("conv-double-reject-node")
        window, confirmation_id = self._create_waiting_window(node, hours=3)
        with self.captureOnCommitCallbacks(execute=True):
            GuardEntry().cancel_confirmation(
                str(confirmation_id),
                self.admin_user.id,
            )
            with self.assertRaises(GuardDenied):
                GuardEntry().cancel_confirmation(
                    str(confirmation_id),
                    self.admin_user.id,
                )
            guard_dispatch.dispatch_due(limit=5)

        window.refresh_from_db()
        self.assertEqual(window.status, NodeMaintenanceWindow.Status.CANCELLED)
        self.assertEqual(self._maintenance_window_audit_count(window.window_id), 1)

    # -- 4. 窗口侧到期兜底（审批行已消失也收敛） --

    def test_expire_due_cancels_overdue_waiting_window(self):
        """审批行缺失时窗口侧到期兜底把超时等待审批窗口收敛为 CANCELLED（APPROVAL_EXPIRED）。"""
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
        """到期兜底同一轮同时收敛排空窗口（EXPIRED）与等待审批窗口（CANCELLED）。"""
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
        """FAILED 排空窗口不被到期兜底回收，仍阻止节点调度（回归锚点）。"""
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

    # -- 辅助函数 --

    def _create_waiting_window(self, node, hours: int = 3):
        """真实走 enter() 建窗口并停在 Guard 确认。"""
        from src.apps.node_manager.services.maintenance_mode import (
            MaintenanceModeRequest,
            NodeMaintenanceModeService,
        )

        with (
            self.captureOnCommitCallbacks(execute=True),
            patch(
                "src.apps.core.guard.confirm.offline.issue_ticket",
                lambda **_kwargs: "maintenance-convergence-ticket",
            ),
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
        self.assertIsNotNone(window.approval_request_id)
        return window, window.approval_request_id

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


if __name__ == "__main__":
    import unittest

    unittest.main()
