"""集群任务更新接口的组归属 IDOR 与权限门控测试。"""

from unittest.mock import patch

import pytest

from src.apps.auth.service import get_permissions
from src.apps.group.group_task.models import GroupTask
from src.tests.base import BaseTestCase
from src.tests.security.fixtures import expand_legacy_nodes
from src.util.jwtUtils import generate_access_token


def test_group_task_detail_update_is_declared_in_security_matrix():
    """任务更新的范围校验已登记在安全矩阵中。"""
    from scripts.generate_security_matrix import security_matrix

    item = next(
        row for row in security_matrix()
        if row['id'] == 'group_task.detail_update_scope'
    )

    assert item['required_permissions'] == ['clusterTask']
    assert '源任务组与目标任务组分别执行 IDOR 校验' in item['must_cover']


@pytest.mark.security
class GroupTaskUpdateSecurityTests(BaseTestCase):
    """任务更新的源组与目标组双向 IDOR 校验。"""

    def setUp(self):
        """准备外部组夹具。"""
        super().setUp()
        self.foreign_group = self.create_group('security-foreign-group')

    @staticmethod
    def _payload(task, target_group, *, command):
        """构造任务更新请求体。"""
        return {
            'uuid': str(task.uuid),
            'taskName': task.name,
            'group': target_group.id,
            'execType': 'interval',
            'command': command,
            'execInterval': 120,
            'enable': True,
        }

    def _task_operator(self):
        """创建持 clusterTask 权限的操作者并返回其令牌。"""
        role = self.create_permission_group(
            'security-task-operator',
            permissions=[*expand_legacy_nodes(('clusterTask',)), 'cluster.group.read'],
        )
        user = self.create_user('security-task-operator-user', role=role)
        return user, generate_access_token(user.id, user.userName)

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_operator_cannot_update_task_owned_by_another_group(self, mock_handle):
        """操作者不能更新他组任务（源组 IDOR 校验）。"""
        operator, token = self._task_operator()
        owned_group = self.create_group('security-owned-target', leader=operator)
        foreign_task = GroupTask.objects.create(
            name='security-foreign-task',
            node_group=self.foreign_group,
            exec_type='interval',
            command='echo before',
            interval=60,
            enable=True,
        )
        granted = get_permissions(operator.id)
        self.assertIn('cluster.task.manage', granted)
        self.assertIn('cluster.group.read', granted)
        self.auth_client(token)

        response = self.client.put(
            f'/api/group-tasks/{foreign_task.uuid}',
            self._payload(foreign_task, owned_group, command='echo hijacked'),
            format='json',
        )

        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()['code'], 'GROUP_ACCESS_DENIED')
        foreign_task.refresh_from_db()
        self.assertEqual(foreign_task.node_group_id, self.foreign_group.id)
        self.assertEqual(foreign_task.command, 'echo before')
        mock_handle.assert_not_called()

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_operator_cannot_reassign_owned_task_to_inaccessible_group(self, mock_handle):
        """操作者不能把本组任务改到无访问权的组（目标组 IDOR 校验）。"""
        operator, token = self._task_operator()
        owned_group = self.create_group('security-owned-source', leader=operator)
        owned_task = GroupTask.objects.create(
            name='security-owned-task',
            node_group=owned_group,
            exec_type='interval',
            command='echo before',
            interval=60,
            enable=True,
        )
        granted = get_permissions(operator.id)
        self.assertIn('cluster.task.manage', granted)
        self.assertIn('cluster.group.read', granted)
        self.auth_client(token)

        response = self.client.put(
            f'/api/group-tasks/{owned_task.uuid}',
            self._payload(owned_task, self.foreign_group, command='echo moved'),
            format='json',
        )

        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()['code'], 'GROUP_ACCESS_DENIED')
        owned_task.refresh_from_db()
        self.assertEqual(owned_task.node_group_id, owned_group.id)
        self.assertEqual(owned_task.command, 'echo before')
        mock_handle.assert_not_called()

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_user_without_cluster_task_permission_cannot_update(self, mock_handle):
        """无 clusterTask 权限的用户不能更新任务。"""
        restricted_role = self.create_permission_group('security-task-denied', permissions=[])
        restricted_user = self.create_user('security-task-denied-user', role=restricted_role)
        token = generate_access_token(restricted_user.id, restricted_user.userName)
        task = GroupTask.objects.create(
            name='security-permission-task',
            node_group=self.foreign_group,
            exec_type='interval',
            command='echo before',
            interval=60,
            enable=True,
        )
        self.auth_client(token)

        response = self.client.put(
            f'/api/group-tasks/{task.uuid}',
            self._payload(task, self.foreign_group, command='echo forbidden'),
            format='json',
        )

        self.assertEqual(response.status_code, 403)
        self.assertEqual(response.json()['code'], 'PERMISSION_DENIED')
        task.refresh_from_db()
        self.assertEqual(task.command, 'echo before')
        mock_handle.assert_not_called()
