"""集群任务审计记录时区处理测试：节点上报的 Unix 时间戳按 UTC 落库。"""
from datetime import datetime, timezone as datetime_timezone
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from unittest.mock import patch
from uuid import uuid4

from asgiref.sync import async_to_sync
from django.test import TransactionTestCase


class GroupTaskAuditTimeZoneTests(TransactionTestCase):
    """GroupTaskResultUtil 任务开始时间的时区语义。"""

    def setUp(self):
        """创建测试所需的节点组与节点。"""
        super().setUp()
        from src.apps.group.manager.models import Node_Group
        from src.apps.node_manager.models import Node

        self.group = Node_Group.objects.create(
            name="group-task-audit-timezone",
            description="",
        )
        self.node = Node.objects.create(
            name="group-task-audit-node",
            token_hash=f"hash-{uuid4().hex}",
            token_salt=f"salt-{uuid4().hex}",
            description="",
        )

    def _task(self):
        """创建一个绑定到测试节点组的间隔型集群任务。"""
        from src.apps.group.group_task.models import GroupTask

        return GroupTask.objects.create(
            name="group-task-audit-timezone-task",
            node_group=self.group,
            exec_type="interval",
            interval=60,
            command="echo timezone",
        )

    def test_node_unix_start_timestamp_is_persisted_as_utc(self):
        """节点上报的 Unix 秒级时间戳按 UTC 解释后写入 start_time。"""
        from src.apps.group.group_task.models import Group_Task_Audit
        from src.apps.group.group_task.utils.GroupTaskResultUtil import GroupTaskResultUtil

        task = self._task()
        result_util = GroupTaskResultUtil(str(self.node.uuid))
        with TemporaryDirectory() as directory, patch(
            "src.apps.group.group_task.utils.GroupTaskResultUtil.apps.get_app_config",
            return_value=SimpleNamespace(group_task_result_save_dir=directory),
        ):
            async_to_sync(result_util.handle_task_start)({
                "uuid": str(task.uuid),
                "mark": "process-1",
                "timestamp": 1735689600,
            })

        audit = Group_Task_Audit.objects.get(group_task=task, node=self.node)
        self.assertEqual(
            audit.start_time,
            datetime(2025, 1, 1, 0, 0, tzinfo=datetime_timezone.utc),
        )

    def test_invalid_node_start_timestamp_creates_no_audit_record(self):
        """时间戳非法时报错，且不留下半写的审计记录。"""
        from src.apps.group.group_task.models import Group_Task_Audit
        from src.apps.group.group_task.utils.GroupTaskResultUtil import GroupTaskResultUtil

        task = self._task()
        result_util = GroupTaskResultUtil(str(self.node.uuid))

        with self.assertRaisesRegex(ValueError, "任务开始时间戳不合法"):
            async_to_sync(result_util.handle_task_start)({
                "uuid": str(task.uuid),
                "mark": "process-1",
                "timestamp": "not-a-timestamp",
            })

        self.assertFalse(Group_Task_Audit.objects.filter(group_task=task).exists())
