"""集群定时任务 API 与 Guard 下发链路集成测试。"""
from __future__ import annotations

from unittest.mock import patch

from src.apps.core.guard.models import GuardConfirmation
from src.apps.group.group_task.models import GroupTask
from src.tests.base import BaseTestCase


class GroupTaskScheduleGuardApiTests(BaseTestCase):
    """集群定时任务 API 与 Guard 下发链路集成测试。"""

    def setUp(self):
        """初始化测试用节点组。"""
        super().setUp()
        self.group = self.create_group("schedule-api-group")

    def _create_task(self, *, enable: bool = True) -> dict:
        """通过 API 创建测试用集群定时任务。"""
        self.auth_client()
        with self.captureOnCommitCallbacks(execute=True):
            response = self.client.post(
                "/api/group-tasks/",
                {
                    "taskName": "api-schedule-task",
                    "group": self.group.id,
                    "execType": "interval",
                    "execInterval": 300,
                    "command": "echo api",
                    "enable": enable,
                },
                format="json",
            )
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()["status"], 1)
        return response.json()

    @patch("src.apps.group.group_task.utils.group_task_util.group_task_change")
    def test_create_task_waits_for_owner_confirmation(self, change):
        """创建启用任务先落确认单，节点在确认前收不到计划。"""
        self._create_task()
        task = GroupTask.objects.get(name="api-schedule-task")
        confirmation = GuardConfirmation.objects.filter(
            automation_ref=f"group_task:{task.uuid}"
        ).first()

        self.assertIsNotNone(confirmation)
        self.assertEqual(confirmation.kind_id, "cluster.group_task.schedule")
        self.assertEqual(confirmation.owner_user_id, self.admin_user.id)
        self.assertEqual(confirmation.status, "challenged")
        change.assert_not_called()

    @patch("src.apps.group.group_task.utils.group_task_util.group_task_change")
    def test_confirmed_schedule_pushes_to_nodes(self, change):
        """负责人确认后 outbox 执行器按快照下发。"""
        from src.apps.core.guard.services.dispatch import (
            dispatch_due,
            enqueue_confirmation_execute,
        )

        self._create_task()
        task = GroupTask.objects.get(name="api-schedule-task")
        confirmation = GuardConfirmation.objects.get(
            automation_ref=f"group_task:{task.uuid}"
        )
        confirmation.status = "confirmed"
        confirmation.challenge_expires_at = None
        confirmation.save(update_fields=["status", "challenge_expires_at"])
        enqueue_confirmation_execute(
            guard_id=str(confirmation.id),
            kind_id=confirmation.kind_id,
            payload_hash=confirmation.payload_hash,
            revision=confirmation.revision,
        )
        dispatch_due()

        change.assert_called_once()
        data = change.call_args.args[1]
        self.assertEqual(data["action"], "add")
        self.assertEqual(data["data"]["uuid"], str(task.uuid))
        confirmation.refresh_from_db()
        self.assertEqual(confirmation.status, "succeeded")

    @patch("src.apps.group.group_task.utils.group_task_util.group_task_change")
    def test_create_with_disabled_owner_is_rejected(self, change):
        """指定已禁用负责人时拒绝创建，避免计划无人可确认。"""
        disabled = self.create_user("api-disabled-owner", disable=True)
        self.auth_client()
        response = self.client.post(
            "/api/group-tasks/",
            {
                "taskName": "invalid-owner-task",
                "group": self.group.id,
                "execType": "interval",
                "execInterval": 300,
                "command": "echo api",
                "enable": True,
                "ownerId": disabled.id,
            },
            format="json",
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(response.json()["code"], "TASK_OWNER_INVALID")
        self.assertFalse(GroupTask.objects.filter(name="invalid-owner-task").exists())
        change.assert_not_called()

    @patch("src.apps.group.group_task.utils.group_task_util.group_task_change")
    def test_cycle_update_replaces_snapshot_and_cycle_row(self, change):
        """更新周期任务后只保留最新周期行，审批快照与下发载荷反映新配置。"""
        from asgiref.sync import async_to_sync

        from src.apps.group.group_task.models import GroupTask_Cycle
        from src.apps.group.group_task.services import schedule_guard
        from src.apps.group.group_task.utils import group_task_util

        self.auth_client()
        with self.captureOnCommitCallbacks(execute=True):
            created = self.client.post(
                "/api/group-tasks/",
                {
                    "taskName": "cycle-update-task",
                    "group": self.group.id,
                    "execType": "cycle",
                    "execCycle": {"time": "10:00", "week": [1]},
                    "command": "echo cycle",
                    "enable": False,
                },
                format="json",
            )
        self.assertEqual(created.status_code, 200)
        task = GroupTask.objects.get(name="cycle-update-task")

        with self.captureOnCommitCallbacks(execute=True):
            updated = self.client.put(
                f"/api/group-tasks/{task.uuid}",
                {
                    "taskName": "cycle-update-task",
                    "group": self.group.id,
                    "execType": "cycle",
                    "execCycle": {"time": "22:30", "week": [5]},
                    "command": "echo cycle",
                    "enable": True,
                },
                format="json",
            )
        self.assertEqual(updated.status_code, 200)
        task.refresh_from_db()
        rows = GroupTask_Cycle.objects.filter(group_task=task)
        self.assertEqual(rows.count(), 1)
        self.assertEqual(rows.first().time.strftime("%H:%M"), "22:30")
        self.assertEqual(
            async_to_sync(group_task_util.getCycle)(task.uuid)["time"],
            "22:30",
        )
        payload = schedule_guard.build_schedule_payload(
            task,
            requested_by_user_id=self.admin_user.id,
        )
        self.assertEqual(payload["time"], 22 * 3600 + 30 * 60)
        self.assertEqual(payload["week"], [5])
        # 更新后仍需负责人确认，确认前不得推送节点。
        change.assert_not_called()
