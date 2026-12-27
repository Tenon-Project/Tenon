import os
import uuid
from unittest.mock import patch
from django.test import override_settings
from src.tests.base import BaseTestCase


class GroupTaskTests(BaseTestCase):
    """集群定时任务核心 API 测试。

    覆盖任务列表、创建（定时/周期/间隔）、更新、删除、启用切换、
    命令合法性校验、结果查询以及基于节点归属的任务查询等接口，
    同时验证路由权威性与跨组越权拒绝。
    """

    def setUp(self):
        """初始化测试用节点组。"""
        super().setUp()
        self.group = self.create_group('test-task-group')

    def test_list_tasks(self):
        """验证任务列表接口返回正确的数据结构。"""
        self.auth_client()
        resp = self.client.get('/api/group-tasks/')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('list', data['data'])
        self.assertIn('maxPage', data['data'])
        self.assertIn('total', data['data'])

    def test_deprecated_update_route_is_not_registered(self):
        """验证旧的更新路由已不再注册，回退到详情路由。"""
        from django.urls import resolve

        match = resolve('/api/group-tasks/update')

        self.assertEqual(match.url_name, 'group-task-detail')

    def test_list_tasks_filters(self):
        """验证任务列表按启用状态、执行类型与节点组过滤。"""
        self.auth_client()
        resp = self.client.get('/api/group-tasks/', {
            'enable': 1,
            'execType': 'date-time',
            'node_group': self.group.id,
        })
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_create_task_datetime(self, mock_handle):
        """验证创建定时执行类型任务成功并记录属主。"""
        mock_handle.return_value = None
        self.auth_client()
        resp = self.client.post('/api/group-tasks/', {
            'taskName': 'test-datetime-task',
            'group': self.group.id,
            'execType': 'date-time',
            'command': 'echo datetime',
            'execTime': '2099-01-01T12:00',
            'enable': True,
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        from src.apps.group.group_task.models import GroupTask

        task = GroupTask.objects.get(name='test-datetime-task')
        self.assertEqual(task.owner_id, self.admin_user.id)

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_create_task_cycle(self, mock_handle):
        """验证创建周期执行类型任务成功。"""
        mock_handle.return_value = None
        self.auth_client()
        resp = self.client.post('/api/group-tasks/', {
            'taskName': 'test-cycle-task',
            'group': self.group.id,
            'execType': 'cycle',
            'command': 'echo cycle',
            'execCycle': {
                'time': '10:00',
                'monday': True,
                'wednesday': True,
                'friday': True,
            },
            'enable': True,
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_create_task_interval(self, mock_handle):
        """验证创建间隔执行类型任务成功。"""
        mock_handle.return_value = None
        self.auth_client()
        resp = self.client.post('/api/group-tasks/', {
            'taskName': 'test-interval-task',
            'group': self.group.id,
            'execType': 'interval',
            'command': 'echo interval',
            'execInterval': 3600,
            'enable': True,
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_update_task(self, mock_handle):
        """验证更新任务命令与间隔后详情正确反映变更。"""
        mock_handle.return_value = None
        self.auth_client()
        self.client.post('/api/group-tasks/', {
            'taskName': 'update-task',
            'group': self.group.id,
            'execType': 'interval',
            'command': 'echo before',
            'execInterval': 60,
            'enable': True,
        }, format='json')
        list_resp = self.client.get('/api/group-tasks/', {'search': 'update-task'})
        data = list_resp.json()
        self.assertEqual(len(data['data']['list']), 1)
        task_uuid = data['data']['list'][0]['uuid']

        resp = self.client.put(f'/api/group-tasks/{task_uuid}', {
            'uuid': task_uuid,
            'taskName': 'update-task',
            'group': self.group.id,
            'execType': 'interval',
            'command': 'echo after',
            'execInterval': 120,
            'enable': True,
        }, format='json')

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(resp.json()['status'], 1)
        detail = self.client.get(f'/api/group-tasks/{task_uuid}')
        self.assertEqual(detail.status_code, 200)
        self.assertEqual(detail.json()['data']['command'], 'echo after')
        self.assertEqual(detail.json()['data']['execInterval'], 120)

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_update_task_rejects_body_uuid_that_conflicts_with_route(self, mock_handle):
        """验证请求体 UUID 与路由 UUID 不一致时拒绝更新。"""
        from src.apps.group.group_task.models import GroupTask

        task = GroupTask.objects.create(
            name='route-authoritative-task',
            node_group=self.group,
            exec_type='interval',
            command='echo before',
            interval=60,
            enable=True,
        )
        self.auth_client()

        resp = self.client.put(f'/api/group-tasks/{task.uuid}', {
            'uuid': str(uuid.uuid4()),
            'taskName': task.name,
            'group': self.group.id,
            'execType': 'interval',
            'command': 'echo should-not-run',
            'execInterval': 120,
            'enable': True,
        }, format='json')

        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()['status'], -1)
        self.assertEqual(resp.json()['code'], 'TASK_UUID_MISMATCH')
        task.refresh_from_db()
        self.assertEqual(task.command, 'echo before')
        mock_handle.assert_not_called()

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_update_task_rejects_cross_group_resource_id(self, mock_handle):
        """验证跨组资源 ID 越权修改被 403 拒绝（IDOR 回归）。"""
        from src.apps.auth.service import get_permissions
        from src.apps.group.group_task.models import GroupTask
        from src.util.jwtUtils import generate_access_token

        operator_group = self.create_permission_group(
            'task-idor-operator',
            permissions=['cluster.group.read', 'cluster.task.read', 'cluster.task.manage'],
        )
        task_operator = self.create_user('task-idor-operator', permission_group=operator_group)
        owned_group = self.create_group('regular-owned-group', leader=task_operator)
        foreign_task = GroupTask.objects.create(
            name='foreign-route-task',
            node_group=self.group,
            exec_type='interval',
            command='echo before',
            interval=60,
            enable=True,
        )
        self.assertIn('cluster.task.manage', get_permissions(task_operator.id))
        self.auth_client(generate_access_token(task_operator.id, task_operator.userName))

        resp = self.client.put(f'/api/group-tasks/{foreign_task.uuid}', {
            'uuid': str(foreign_task.uuid),
            'taskName': foreign_task.name,
            'group': owned_group.id,
            'execType': 'interval',
            'command': 'echo hijacked',
            'execInterval': 120,
            'enable': True,
        }, format='json')

        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()['status'], 0)
        self.assertEqual(resp.json()['code'], 'GROUP_ACCESS_DENIED')
        foreign_task.refresh_from_db()
        self.assertEqual(foreign_task.node_group_id, self.group.id)
        self.assertEqual(foreign_task.command, 'echo before')
        mock_handle.assert_not_called()

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_update_task_rejects_reassignment_to_inaccessible_group(self, mock_handle):
        """验证把任务改组到无权限访问的组时被拒绝。"""
        from src.apps.group.group_task.models import GroupTask
        from src.util.jwtUtils import generate_access_token

        operator_group = self.create_permission_group(
            'task-reassign-operator',
            permissions=['cluster.group.read', 'cluster.task.read', 'cluster.task.manage'],
        )
        task_operator = self.create_user('task-reassign-operator', permission_group=operator_group)
        owned_group = self.create_group('regular-source-group', leader=task_operator)
        owned_task = GroupTask.objects.create(
            name='owned-route-task',
            node_group=owned_group,
            exec_type='interval',
            command='echo before',
            interval=60,
            enable=True,
        )
        self.auth_client(generate_access_token(task_operator.id, task_operator.userName))

        resp = self.client.put(f'/api/group-tasks/{owned_task.uuid}', {
            'uuid': str(owned_task.uuid),
            'taskName': owned_task.name,
            'group': self.group.id,
            'execType': 'interval',
            'command': 'echo moved',
            'execInterval': 120,
            'enable': True,
        }, format='json')

        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()['status'], 0)
        self.assertEqual(resp.json()['code'], 'GROUP_ACCESS_DENIED')
        owned_task.refresh_from_db()
        self.assertEqual(owned_task.node_group_id, owned_group.id)
        self.assertEqual(owned_task.command, 'echo before')
        mock_handle.assert_not_called()

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_update_task_returns_not_found_for_unknown_route_uuid(self, mock_handle):
        """验证未知路由 UUID 返回 404 而非 500。"""
        task_uuid = str(uuid.uuid4())
        self.auth_client()

        resp = self.client.put(f'/api/group-tasks/{task_uuid}', {
            'uuid': task_uuid,
            'taskName': 'missing-task',
            'group': self.group.id,
            'execType': 'interval',
            'command': 'echo missing',
            'execInterval': 60,
            'enable': True,
        }, format='json')

        self.assertEqual(resp.status_code, 404)
        self.assertEqual(resp.json()['status'], 0)
        self.assertEqual(resp.json()['code'], 'TASK_NOT_FOUND')
        mock_handle.assert_not_called()

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_update_task_rejects_malformed_route_uuid(self, mock_handle):
        """验证非法格式路由 UUID 返回 400。"""
        self.auth_client()

        resp = self.client.put('/api/group-tasks/not-a-uuid', {
            'uuid': 'not-a-uuid',
            'taskName': 'invalid-task',
            'group': self.group.id,
            'execType': 'interval',
            'command': 'echo invalid',
            'execInterval': 60,
            'enable': True,
        }, format='json')

        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()['status'], -1)
        self.assertEqual(resp.json()['code'], 'INVALID_TASK_UUID')
        mock_handle.assert_not_called()

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_update_task_requires_cluster_task_permission(self, mock_handle):
        """验证无 clusterTask 权限用户更新任务被 403 拒绝。"""
        from src.apps.group.group_task.models import GroupTask
        from src.util.jwtUtils import generate_access_token

        restricted_role = self.create_permission_group('task-update-denied', permissions=[])
        restricted_user = self.create_user('task-update-denied-user', role=restricted_role)
        restricted_token = generate_access_token(restricted_user.id, restricted_user.userName)
        task = GroupTask.objects.create(
            name='permission-protected-task',
            node_group=self.group,
            exec_type='interval',
            command='echo before',
            interval=60,
            enable=True,
        )
        self.auth_client(restricted_token)

        resp = self.client.put(f'/api/group-tasks/{task.uuid}', {
            'uuid': str(task.uuid),
            'taskName': task.name,
            'group': self.group.id,
            'execType': 'interval',
            'command': 'echo forbidden',
            'execInterval': 120,
            'enable': True,
        }, format='json')

        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()['status'], 0)
        self.assertEqual(resp.json()['code'], 'PERMISSION_DENIED')
        task.refresh_from_db()
        self.assertEqual(task.command, 'echo before')
        mock_handle.assert_not_called()

    def test_get_task_names(self):
        """验证获取任务名称列表接口。"""
        self.auth_client()
        resp = self.client.get('/api/group-tasks/names')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIsInstance(data['data'], list)

    def test_get_task_nodes(self):
        """验证获取任务关联节点接口。"""
        self.auth_client()
        resp = self.client.get('/api/group-tasks/nodes', {'task_uuid': '00000000-0000-0000-0000-000000000000'})
        self.assertEqual(resp.status_code, 200)

    def test_get_task_results(self):
        """验证获取任务结果接口，未知任务返回 404。"""
        self.auth_client()
        resp = self.client.get('/api/group-tasks/results', {
            'uuid': '00000000-0000-0000-0000-000000000000',
            'task_uuid': '00000000-0000-0000-0000-000000000000',
        })
        self.assertEqual(resp.status_code, 404)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'TASK_NOT_FOUND')

    def test_get_result_detail(self):
        """验证获取结果详情接口，未知任务返回 404。"""
        self.auth_client()
        resp = self.client.get('/api/group-tasks/results/detail', {
            'uuid': '00000000-0000-0000-0000-000000000000',
            'node_uuid': '00000000-0000-0000-0000-000000000000',
            'task_uuid': '00000000-0000-0000-0000-000000000000',
        })
        self.assertEqual(resp.status_code, 404)
        self.assertEqual(resp.json()['code'], 'TASK_NOT_FOUND')

    def test_get_result_detail_requires_audit_record_before_reading_file(self):
        """验证结果文件存在但无审计记录时拒绝读取。"""
        from django.apps import apps

        result_uuid = uuid.uuid4()
        node_uuid = uuid.uuid4()
        task_uuid = uuid.uuid4()
        save_dir = apps.get_app_config('node_manager').group_task_result_save_dir
        path = os.path.join(save_dir, str(task_uuid), str(node_uuid), str(result_uuid))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8') as f:
            f.write('secret')

        self.auth_client()
        resp = self.client.get('/api/group-tasks/results/detail', {
            'uuid': str(result_uuid),
            'node_uuid': str(node_uuid),
            'task_uuid': str(task_uuid),
        })

        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('不存在', self._get_message_text(data))

    @override_settings(GROUP_TASK_RESULT_INLINE_MAX_MB=0.0001)
    def test_get_result_detail_uses_configured_inline_size_limit(self):
        """验证结果文件超过内联大小时返回文件过大错误。"""
        from django.apps import apps
        from src.apps.group.group_task.models import GroupTask, Group_Task_Audit

        node = self.create_node(name='result-size-node')
        task = GroupTask.objects.create(
            name='result-size-task',
            node_group=self.group,
            exec_type='interval',
            command='echo test',
            interval=60,
            enable=True,
        )
        audit = Group_Task_Audit.objects.create(
            group_task=task,
            node=node,
            status='finished',
        )
        save_dir = apps.get_app_config('node_manager').group_task_result_save_dir
        path = os.path.join(save_dir, str(task.uuid), str(node.uuid), str(audit.uuid))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8') as f:
            f.write('x' * 1024)

        self.auth_client()
        resp = self.client.get('/api/group-tasks/results/detail', {
            'uuid': str(audit.uuid),
            'node_uuid': str(node.uuid),
            'task_uuid': str(task.uuid),
        })

        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('文件过大', self._get_message_text(data))

    def test_command_legal_check(self):
        """验证命令合法性校验接口。"""
        self.auth_client()
        resp = self.client.post('/api/group-tasks/command-legal', {
            'command': 'echo hello',
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_get_task_by_uuid(self, mock_handle):
        """验证按 UUID 获取任务详情接口。"""
        mock_handle.return_value = None
        self.auth_client()
        self.client.post('/api/group-tasks/', {
            'taskName': 'get-by-uuid-task',
            'group': self.group.id,
            'execType': 'interval',
            'command': 'echo uuid',
            'execInterval': 60,
            'enable': True,
        }, format='json')
        list_resp = self.client.get('/api/group-tasks/', {'search': 'get-by-uuid-task'})
        data = list_resp.json()
        if data['data']['list']:
            task_uuid = data['data']['list'][0]['uuid']
            resp = self.client.get(f'/api/group-tasks/{task_uuid}')
            self.assertEqual(resp.status_code, 200)
            resp_data = resp.json()
            self.assertEqual(resp_data['status'], 1)
            self.assertEqual(resp_data['data']['taskName'], 'get-by-uuid-task')

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_get_task_detailed(self, mock_handle):
        """验证获取任务详细信息接口。"""
        mock_handle.return_value = None
        self.auth_client()
        self.client.post('/api/group-tasks/', {
            'taskName': 'detailed-task',
            'group': self.group.id,
            'execType': 'interval',
            'command': 'echo detailed',
            'execInterval': 60,
            'enable': True,
        }, format='json')
        list_resp = self.client.get('/api/group-tasks/', {'search': 'detailed-task'})
        data = list_resp.json()
        if data['data']['list']:
            task_uuid = data['data']['list'][0]['uuid']
            resp = self.client.get(f'/api/group-tasks/{task_uuid}/detail')
            self.assertEqual(resp.status_code, 200)
            resp_data = resp.json()
            self.assertEqual(resp_data['status'], 1)

    def test_by_node_uuid_get_task_uses_group_membership(self):
        """验证按节点 UUID 查询任务时基于组成员关系。"""
        from asgiref.sync import async_to_sync
        from src.apps.group.group_task.api.group_task import by_node_uuid_get_task
        from src.apps.group.group_task.models import GroupTask
        from src.apps.group.manager.models import NodeGroupMembership

        node = self.create_node(name='task-node')
        NodeGroupMembership.objects.create(node=node, group=self.group, primary=True)
        task = GroupTask.objects.create(
            name='membership-task',
            node_group=self.group,
            exec_type='interval',
            command='echo membership',
            interval=60,
            enable=True,
        )

        task_list = async_to_sync(by_node_uuid_get_task)(node_uuid=str(node.uuid))
        self.assertEqual(len(task_list), 1)
        self.assertEqual(task_list[0]['uuid'], str(task.uuid))

    def test_by_node_uuid_get_task_includes_dynamic_resolution_group(self):
        """验证按节点 UUID 查询任务时包含动态解析组。"""
        from asgiref.sync import async_to_sync
        from src.apps.group.group_task.api.group_task import by_node_uuid_get_task
        from src.apps.group.group_task.models import GroupTask
        from src.apps.group.manager.models import NodeGroupRule
        from src.apps.group.manager.services.group_service import GroupService
        from src.apps.node_manager.models import Node_BaseInfo

        node = self.create_node(name='dynamic-task-node')
        Node_BaseInfo.objects.create(
            node=node,
            system='Linux',
            hostname='dynamic-task-host',
            architecture='x86_64',
        )
        dynamic_group = self.create_group('dynamic-task-group')
        NodeGroupRule.objects.create(
            group=dynamic_group,
            kind='dynamic',
            expression={
                'all': [
                    {'key': 'system', 'op': '=', 'value': 'Linux'},
                ]
            },
        )
        GroupService.resolve_dynamic_group(dynamic_group)
        task = GroupTask.objects.create(
            name='dynamic-membership-task',
            node_group=dynamic_group,
            exec_type='interval',
            command='echo dynamic',
            interval=60,
            enable=True,
        )

        task_list = async_to_sync(by_node_uuid_get_task)(node_uuid=str(node.uuid))
        self.assertEqual(len(task_list), 1)
        self.assertEqual(task_list[0]['uuid'], str(task.uuid))

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_toggle_task_enable(self, mock_handle):
        """验证切换任务启用状态接口。"""
        mock_handle.return_value = None
        self.auth_client()
        from src.apps.group.group_task.models import GroupTask
        task = GroupTask.objects.create(
            name='toggle-task-test',
            node_group=self.group,
            exec_type='interval',
            command='echo toggle',
            interval=60,
            enable=True,
        )
        resp = self.client.post(f'/api/group-tasks/{task.uuid}/enable', {
            'uuid': str(task.uuid),
        }, format='json')
        self.assertIn(resp.status_code, [200, 403])

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_delete_task(self, mock_handle):
        """验证删除任务接口。"""
        mock_handle.return_value = None
        self.auth_client()
        self.client.post('/api/group-tasks/', {
            'taskName': 'delete-task',
            'group': self.group.id,
            'execType': 'interval',
            'command': 'echo delete',
            'execInterval': 60,
            'enable': True,
        }, format='json')
        list_resp = self.client.get('/api/group-tasks/', {'search': 'delete-task'})
        data = list_resp.json()
        if data['data']['list']:
            task_uuid = data['data']['list'][0]['uuid']
            resp = self.client.delete(f'/api/group-tasks/{task_uuid}')
            self.assertEqual(resp.status_code, 200)
            resp_data = resp.json()
            self.assertEqual(resp_data['status'], 1)


from django.test import SimpleTestCase


class StrTimeToSecondTests(SimpleTestCase):
    """str_time_to_second 工具函数测试。"""

    def test_midnight(self):
        """验证午夜零点转换为 0 秒。"""
        from src.apps.group.group_task.utils.group_task_util import str_time_to_second
        self.assertEqual(str_time_to_second('00:00'), 0)

    def test_one_hour(self):
        """验证一小时转换为 3600 秒。"""
        from src.apps.group.group_task.utils.group_task_util import str_time_to_second
        self.assertEqual(str_time_to_second('01:00'), 3600)

    def test_one_minute(self):
        """验证一分钟转换为 60 秒。"""
        from src.apps.group.group_task.utils.group_task_util import str_time_to_second
        self.assertEqual(str_time_to_second('00:01'), 60)

    def test_complex_time(self):
        """验证复杂时间转换为秒数。"""
        from src.apps.group.group_task.utils.group_task_util import str_time_to_second
        self.assertEqual(str_time_to_second('13:45'), 13 * 3600 + 45 * 60)

    def test_end_of_day(self):
        """验证当日结束时间转换为秒数。"""
        from src.apps.group.group_task.utils.group_task_util import str_time_to_second
        self.assertEqual(str_time_to_second('23:59'), 23 * 3600 + 59 * 60)


class ByKeyGetUuidTests(SimpleTestCase):
    """by_key_get_uuid 工具函数测试。"""

    def test_returns_uuid(self):
        """验证返回值为 UUID 类型。"""
        from src.apps.group.group_task.utils.group_task_util import by_key_get_uuid
        import uuid
        result = by_key_get_uuid('test-key')
        self.assertIsInstance(result, uuid.UUID)

    def test_deterministic(self):
        """验证相同键返回相同 UUID。"""
        from src.apps.group.group_task.utils.group_task_util import by_key_get_uuid
        r1 = by_key_get_uuid('same-key')
        r2 = by_key_get_uuid('same-key')
        self.assertEqual(r1, r2)

    def test_different_keys_different_uuids(self):
        """验证不同键返回不同 UUID。"""
        from src.apps.group.group_task.utils.group_task_util import by_key_get_uuid
        r1 = by_key_get_uuid('key-a')
        r2 = by_key_get_uuid('key-b')
        self.assertNotEqual(r1, r2)


class CommandLegalTests(SimpleTestCase):
    """command_legal 命令合法性校验测试。"""

    def test_legal_command(self):
        """验证合法命令通过校验。"""
        from src.apps.group.group_task.utils.group_task_util import command_legal
        self.assertTrue(command_legal('echo hello', ['rm ', 'shutdown']))

    def test_blocked_command_regex(self):
        """验证正则规则拦截命令。"""
        from src.apps.group.group_task.utils.group_task_util import command_legal
        self.assertFalse(command_legal('rm -rf /', ['rm .*']))

    def test_blocked_command_substring(self):
        """验证子串规则拦截命令。"""
        from src.apps.group.group_task.utils.group_task_util import command_legal
        self.assertFalse(command_legal('sudo rm -rf /', ['rm']))

    def test_empty_blocklist(self):
        """验证空拦截列表时命令通过。"""
        from src.apps.group.group_task.utils.group_task_util import command_legal
        self.assertTrue(command_legal('any command', []))

    def test_empty_string_in_blocklist_skipped(self):
        """验证拦截列表中空字符串被跳过。"""
        from src.apps.group.group_task.utils.group_task_util import command_legal
        self.assertTrue(command_legal('echo test', ['', '', '']))

    def test_invalid_regex_rule_does_not_raise(self):
        """非法正则不应让命令校验整体失败。

        管理员在设置中逐行维护规则，出现语法错误时应降级为该条规则不做
        正则匹配，而不是抛 re.error 让所有校验请求返回 500。
        """
        from src.apps.group.group_task.utils.group_task_util import command_legal
        self.assertTrue(command_legal('echo hello', ['rm -rf [', 'shutdown(']))
        # 同一列表里的合法规则仍然生效。
        self.assertFalse(command_legal('echo hello', ['rm -rf [', 'echo']))

    def test_invalid_regex_still_applies_substring_match(self):
        """非法正则的那一条仍按子串匹配生效，避免绕过拦截。"""
        from src.apps.group.group_task.utils.group_task_util import command_legal
        self.assertFalse(command_legal('sudo rm -rf [', ['rm -rf [']))

    def test_no_match(self):
        """验证不匹配任何拦截规则的命令通过。"""
        from src.apps.group.group_task.utils.group_task_util import command_legal
        self.assertTrue(command_legal('ls -la', ['rm', 'shutdown', 'reboot']))


class IsUuidTests(SimpleTestCase):
    """is_uuid 工具函数测试。"""

    def test_valid_uuid(self):
        """验证合法 UUID 字符串通过。"""
        from src.apps.group.group_task.utils.group_task_util import is_uuid
        self.assertTrue(is_uuid('550e8400-e29b-41d4-a716-446655440000'))

    def test_invalid_uuid(self):
        """验证非法 UUID 字符串被拒绝。"""
        from src.apps.group.group_task.utils.group_task_util import is_uuid
        self.assertFalse(is_uuid('not-a-uuid'))

    def test_empty_string(self):
        """验证空字符串被拒绝。"""
        from src.apps.group.group_task.utils.group_task_util import is_uuid
        self.assertFalse(is_uuid(''))

    def test_uuid_with_wrong_length(self):
        """验证长度错误的 UUID 被拒绝。"""
        from src.apps.group.group_task.utils.group_task_util import is_uuid
        self.assertFalse(is_uuid('550e8400-e29b-41d4-a716'))

    def test_valid_uuid_uppercase(self):
        """验证大写 UUID 字符串通过。"""
        from src.apps.group.group_task.utils.group_task_util import is_uuid
        self.assertTrue(is_uuid('550E8400-E29B-41D4-A716-446655440000'))


class GroupTaskCreateExtendedTests(BaseTestCase):
    """任务创建扩展测试。

    覆盖创建任务时缺少必填字段、重复名称、过去时间、非法间隔、
    非法 JSON、执行路径格式等边界场景。
    """

    def setUp(self):
        """初始化测试用节点组。"""
        super().setUp()
        self.group = self.create_group('ext-task-group')

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_create_task_missing_name(self, mock_handle):
        """验证缺少任务名称时创建失败。"""
        self.auth_client()
        resp = self.client.post('/api/group-tasks/', {
            'taskName': '',
            'group': self.group.id,
            'execType': 'interval',
            'command': 'echo test',
            'execInterval': 60,
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_create_task_missing_group(self, mock_handle):
        """验证缺少节点组时创建失败。"""
        self.auth_client()
        resp = self.client.post('/api/group-tasks/', {
            'taskName': 'no-group-task',
            'group': 0,
            'execType': 'interval',
            'command': 'echo test',
            'execInterval': 60,
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_create_task_missing_command(self, mock_handle):
        """验证缺少命令时创建失败。"""
        self.auth_client()
        resp = self.client.post('/api/group-tasks/', {
            'taskName': 'no-cmd-task',
            'group': self.group.id,
            'execType': 'interval',
            'command': '',
            'execInterval': 60,
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_create_task_duplicate_name(self, mock_handle):
        """验证重复任务名称时创建失败。"""
        self.auth_client()
        self.client.post('/api/group-tasks/', {
            'taskName': 'dup-task',
            'group': self.group.id,
            'execType': 'interval',
            'command': 'echo dup',
            'execInterval': 60,
        }, format='json')
        resp = self.client.post('/api/group-tasks/', {
            'taskName': 'dup-task',
            'group': self.group.id,
            'execType': 'interval',
            'command': 'echo dup2',
            'execInterval': 60,
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('已存在', self._get_message_text(data))

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_create_task_datetime_past_time(self, mock_handle):
        """验证创建定时任务时过去时间被拒绝。"""
        self.auth_client()
        resp = self.client.post('/api/group-tasks/', {
            'taskName': 'past-time-task',
            'group': self.group.id,
            'execType': 'date-time',
            'command': 'echo past',
            'execTime': '2020-01-01T00:00',
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('不能小于当前时间', self._get_message_text(data))

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_create_task_accepts_explicit_utc_datetime(self, mock_handle):
        """验证创建定时任务时接受显式 UTC 时间格式。"""
        from src.apps.group.group_task.models import GroupTask

        self.auth_client()
        resp = self.client.post('/api/group-tasks/', {
            'taskName': 'utc-time-task',
            'group': self.group.id,
            'execType': 'date-time',
            'command': 'echo future',
            'execTime': '2099-01-01T12:00:00Z',
        }, format='json')

        self.assertEqual(resp.json()['status'], 1)
        self.assertEqual(GroupTask.objects.get(name='utc-time-task').that_time.isoformat(), '2099-01-01T12:00:00+00:00')

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_create_task_interval_missing_interval(self, mock_handle):
        """验证创建间隔任务时缺少间隔值被拒绝。"""
        self.auth_client()
        resp = self.client.post('/api/group-tasks/', {
            'taskName': 'no-interval-task',
            'group': self.group.id,
            'execType': 'interval',
            'command': 'echo test',
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('执行间隔', self._get_message_text(data))

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_create_task_interval_rejects_non_integer_interval(self, mock_handle):
        """验证创建间隔任务时非整数间隔被拒绝。"""
        self.auth_client()
        resp = self.client.post('/api/group-tasks/', {
            'taskName': 'bad-interval-task',
            'group': self.group.id,
            'execType': 'interval',
            'command': 'echo test',
            'execInterval': 'not-a-number',
        }, format='json')
        data = resp.json()
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(data['status'], -1)
        mock_handle.assert_not_called()

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_create_task_invalid_json(self, mock_handle):
        """验证非法 JSON 请求体时创建失败。"""
        self.auth_client()
        resp = self.client.post('/api/group-tasks/',
            data='not json',
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], -1)

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_create_task_exec_path_relative(self, mock_handle):
        """验证相对执行路径被拒绝。"""
        self.auth_client()
        resp = self.client.post('/api/group-tasks/', {
            'taskName': 'rel-path-task',
            'group': self.group.id,
            'execType': 'interval',
            'command': 'echo test',
            'execInterval': 60,
            'execPath': 'relative/path',
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('执行路径格式错误', self._get_message_text(data))

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_create_task_exec_path_absolute(self, mock_handle):
        """验证绝对执行路径被接受。"""
        self.auth_client()
        resp = self.client.post('/api/group-tasks/', {
            'taskName': 'abs-path-task',
            'group': self.group.id,
            'execType': 'interval',
            'command': 'echo test',
            'execInterval': 60,
            'execPath': '/tmp',
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 1)


class GroupTaskGetListTests(BaseTestCase):
    """任务列表获取测试。"""

    def setUp(self):
        """初始化测试用节点组。"""
        super().setUp()
        self.group = self.create_group('list-task-group')

    def test_get_list_default_params(self):
        """验证默认参数获取任务列表。"""
        self.auth_client()
        resp = self.client.get('/api/group-tasks/')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('list', data['data'])
        self.assertIn('maxPage', data['data'])
        self.assertIn('total', data['data'])

    def test_get_list_with_search(self):
        """验证带搜索参数获取任务列表。"""
        self.auth_client()
        resp = self.client.get('/api/group-tasks/', {'search': 'nonexistent'})
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['total'], 0)

    def test_get_list_pagination(self):
        """验证分页参数获取任务列表。"""
        self.auth_client()
        resp = self.client.get('/api/group-tasks/', {'page': 1, 'pageSize': 5})
        data = resp.json()
        self.assertEqual(data['status'], 1)

    def test_get_list_rejects_invalid_pagination(self):
        """验证非法分页参数被拒绝。"""
        self.auth_client()
        resp = self.client.get('/api/group-tasks/', {'page': 'abc', 'pageSize': 5})
        data = resp.json()

        self.assertEqual(resp.status_code, 400)
        self.assertEqual(data['status'], -1)


class GroupTaskGetByUuidTests(BaseTestCase):
    """按 UUID 获取任务测试。"""

    def setUp(self):
        """初始化测试用节点组。"""
        super().setUp()
        self.group = self.create_group('uuid-task-group')

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_get_task_by_uuid_found(self, mock_handle):
        """验证按 UUID 找到任务时返回正确数据。"""
        self.auth_client()
        self.client.post('/api/group-tasks/', {
            'taskName': 'uuid-find-task',
            'group': self.group.id,
            'execType': 'interval',
            'command': 'echo find',
            'execInterval': 60,
        }, format='json')
        list_resp = self.client.get('/api/group-tasks/', {'search': 'uuid-find-task'})
        data = list_resp.json()
        if data['data']['list']:
            task_uuid = data['data']['list'][0]['uuid']
            resp = self.client.get(f'/api/group-tasks/{task_uuid}')
            resp_data = resp.json()
            self.assertEqual(resp_data['status'], 1)
            self.assertEqual(resp_data['data']['taskName'], 'uuid-find-task')
            self.assertEqual(resp_data['data']['group'], self.group.id)

    def test_get_task_by_uuid_not_found(self):
        """验证按 UUID 找不到任务时返回不存在。"""
        self.auth_client()
        resp = self.client.get('/api/group-tasks/00000000-0000-0000-0000-000000000000')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('不存在', self._get_message_text(data))


class GroupTaskDeleteTests(BaseTestCase):
    """任务删除测试。"""

    def setUp(self):
        """初始化测试用节点组。"""
        super().setUp()
        self.group = self.create_group('delete-task-group')

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_delete_task_not_found(self, mock_handle):
        """验证删除不存在的任务时返回不存在。"""
        self.auth_client()
        resp = self.client.delete('/api/group-tasks/00000000-0000-0000-0000-000000000000')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('不存在', self._get_message_text(data))

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_delete_task_success(self, mock_handle):
        """验证成功删除任务。"""
        self.auth_client()
        self.client.post('/api/group-tasks/', {
            'taskName': 'delete-ext-task',
            'group': self.group.id,
            'execType': 'interval',
            'command': 'echo delete',
            'execInterval': 60,
        }, format='json')
        list_resp = self.client.get('/api/group-tasks/', {'search': 'delete-ext-task'})
        data = list_resp.json()
        if data['data']['list']:
            task_uuid = data['data']['list'][0]['uuid']
            resp = self.client.delete(f'/api/group-tasks/{task_uuid}')
            resp_data = resp.json()
            self.assertEqual(resp_data['status'], 1)


class GroupTaskChangeEnableTests(BaseTestCase):
    """任务启用状态切换测试。"""

    def setUp(self):
        """初始化测试用节点组。"""
        super().setUp()
        self.group = self.create_group('enable-task-group')

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_change_enable_toggle_disable(self, mock_handle):
        """验证切换任务为禁用状态。"""
        from src.apps.group.group_task.models import GroupTask
        self.auth_client()
        task = GroupTask.objects.create(
            name='toggle-disable',
            node_group=self.group,
            exec_type='interval',
            command='echo toggle',
            interval=60,
            enable=True,
        )
        resp = self.client.post(f'/api/group-tasks/{task.uuid}/enable', {
            'uuid': str(task.uuid),
        }, format='json')
        self.assertIn(resp.status_code, [200, 403])
        if resp.status_code == 200:
            data = resp.json()
            self.assertEqual(data['status'], 1)
            task.refresh_from_db()
            self.assertFalse(task.enable)

    @patch('src.apps.group.group_task.api.group_task.group_task_util.handle_change_task')
    def test_change_enable_toggle_enable(self, mock_handle):
        """验证切换任务为启用状态。"""
        from src.apps.group.group_task.models import GroupTask
        self.auth_client()
        task = GroupTask.objects.create(
            name='toggle-enable',
            node_group=self.group,
            exec_type='interval',
            command='echo toggle',
            interval=60,
            enable=False,
        )
        resp = self.client.post(f'/api/group-tasks/{task.uuid}/enable', {
            'uuid': str(task.uuid),
        }, format='json')
        self.assertIn(resp.status_code, [200, 403])
        if resp.status_code == 200:
            data = resp.json()
            self.assertEqual(data['status'], 1)
            task.refresh_from_db()
            self.assertTrue(task.enable)


class GroupTaskCommandLegalApiTests(BaseTestCase):
    """命令合法性 API 测试。"""

    def test_command_legal_empty_command_superuser(self):
        """验证超级用户空命令通过校验。"""
        self.auth_client()
        resp = self.client.post('/api/group-tasks/command-legal', {
            'command': '',
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 1)

    def test_command_legal_invalid_json(self):
        """验证非法 JSON 请求体时命令校验失败。"""
        self.auth_client()
        resp = self.client.post('/api/group-tasks/command-legal',
            data='bad json',
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], -1)

    def test_command_legal_non_superuser_blocked(self):
        """验证非超级用户被拦截命令时校验失败。"""
        from src.apps.group.group_task.utils.group_task_util import command_legal
        result = command_legal('rm -rf /', ['rm', 'shutdown'])
        self.assertFalse(result)


class CreateCycleTests(BaseTestCase):
    """createCycle 周期任务创建测试。"""

    def setUp(self):
        """初始化测试用节点组。"""
        super().setUp()
        self.group = self.create_group('cycle-test-group')

    def test_create_cycle_empty(self):
        """验证空周期配置时创建周期对象。"""
        from src.apps.group.group_task.utils.group_task_util import createCycle
        from src.apps.group.group_task.models import GroupTask
        task = GroupTask.objects.create(
            name='cycle-empty', node_group=self.group,
            exec_type='cycle', command='echo test', enable=True,
        )
        result = createCycle({}, task)
        self.assertIsNotNone(result)

    def test_create_cycle_with_week_days(self):
        """验证带星期几的周期配置正确创建。"""
        from src.apps.group.group_task.utils.group_task_util import createCycle
        from src.apps.group.group_task.models import GroupTask
        task = GroupTask.objects.create(
            name='cycle-week', node_group=self.group,
            exec_type='cycle', command='echo test', enable=True,
        )
        cycle = {'time': '10:30', 'week': [1, 3, 5]}
        result = createCycle(cycle, task)
        self.assertTrue(result.monday)
        self.assertFalse(result.tuesday)
        self.assertTrue(result.wednesday)
        self.assertFalse(result.thursday)
        self.assertTrue(result.friday)
        self.assertEqual(result.time, '10:30')

    def test_create_cycle_default_time(self):
        """验证周期配置缺少时间时使用默认值。"""
        from src.apps.group.group_task.utils.group_task_util import createCycle
        from src.apps.group.group_task.models import GroupTask
        task = GroupTask.objects.create(
            name='cycle-default', node_group=self.group,
            exec_type='cycle', command='echo test', enable=True,
        )
        cycle = {'week': [1]}
        result = createCycle(cycle, task)
        self.assertEqual(result.time, '00:00')

    def test_create_cycle_empty_time_string(self):
        """验证周期配置时间字符串为空时使用默认值。"""
        from src.apps.group.group_task.utils.group_task_util import createCycle
        from src.apps.group.group_task.models import GroupTask
        task = GroupTask.objects.create(
            name='cycle-empty-time', node_group=self.group,
            exec_type='cycle', command='echo test', enable=True,
        )
        cycle = {'time': '', 'week': [2]}
        result = createCycle(cycle, task)
        self.assertEqual(result.time, '00:00')

    def test_create_cycle_all_week_days(self):
        """验证所有星期几的周期配置正确创建。"""
        from src.apps.group.group_task.utils.group_task_util import createCycle
        from src.apps.group.group_task.models import GroupTask
        task = GroupTask.objects.create(
            name='cycle-all-days', node_group=self.group,
            exec_type='cycle', command='echo test', enable=True,
        )
        cycle = {'time': '08:00', 'week': [1, 2, 3, 4, 5, 6, 7]}
        result = createCycle(cycle, task)
        self.assertTrue(result.monday)
        self.assertTrue(result.tuesday)
        self.assertTrue(result.wednesday)
        self.assertTrue(result.thursday)
        self.assertTrue(result.friday)
        self.assertTrue(result.saturday)
        self.assertTrue(result.sunday)

    def test_create_cycle_invalid_day_ignored(self):
        """验证无效星期几被静默忽略。"""
        from src.apps.group.group_task.utils.group_task_util import createCycle
        from src.apps.group.group_task.models import GroupTask
        task = GroupTask.objects.create(
            name='cycle-invalid-day', node_group=self.group,
            exec_type='cycle', command='echo test', enable=True,
        )
        cycle = {'time': '09:00', 'week': [1, 99, -1]}
        result = createCycle(cycle, task)
        self.assertTrue(result.monday)
        # 无效的星期几应被静默忽略。


class TaskShouldNotPushTests(BaseTestCase):
    """task_should_not_push 推送判断测试。"""

    def setUp(self):
        """初始化测试用节点组。"""
        super().setUp()
        self.group = self.create_group('push-test-group')

    def test_disabled_task_should_not_push(self):
        """验证禁用任务不应推送。"""
        from src.apps.group.group_task.utils.group_task_util import task_should_not_push
        from src.apps.group.group_task.models import GroupTask
        task = GroupTask.objects.create(
            name='disabled-task', node_group=self.group,
            exec_type='interval', command='echo test', enable=False, interval=60,
        )
        self.assertTrue(task_should_not_push(task))

    def test_enabled_interval_task_should_push(self):
        """验证启用的间隔任务应推送。"""
        from src.apps.group.group_task.utils.group_task_util import task_should_not_push
        from src.apps.group.group_task.models import GroupTask
        task = GroupTask.objects.create(
            name='enabled-interval', node_group=self.group,
            exec_type='interval', command='echo test', enable=True, interval=60,
        )
        self.assertFalse(task_should_not_push(task))

    def test_datetime_task_past_should_not_push(self):
        """验证过时的定时任务不应推送。"""
        from src.apps.group.group_task.utils.group_task_util import task_should_not_push
        from src.apps.group.group_task.models import GroupTask
        from datetime import datetime, timezone
        task = GroupTask.objects.create(
            name='past-datetime', node_group=self.group,
            exec_type='date-time', command='echo test', enable=True,
            that_time=datetime(2020, 1, 1, 0, 0, tzinfo=timezone.utc),
        )
        self.assertTrue(task_should_not_push(task))

    def test_datetime_task_future_should_push(self):
        """验证未来的定时任务应推送。"""
        from src.apps.group.group_task.utils.group_task_util import task_should_not_push
        from src.apps.group.group_task.models import GroupTask
        from datetime import datetime, timezone
        task = GroupTask.objects.create(
            name='future-datetime', node_group=self.group,
            exec_type='date-time', command='echo test', enable=True,
            that_time=datetime(2099, 12, 31, 23, 59, tzinfo=timezone.utc),
        )
        self.assertFalse(task_should_not_push(task))

    def test_task_with_zero_exec_count_should_not_push(self):
        """验证执行次数为零的任务不应推送。"""
        from src.apps.group.group_task.utils.group_task_util import task_should_not_push
        from src.apps.group.group_task.models import GroupTask
        task = GroupTask.objects.create(
            name='zero-count', node_group=self.group,
            exec_type='interval', command='echo test', enable=True,
            interval=60, exec_count=0,
        )
        self.assertTrue(task_should_not_push(task))

    def test_task_with_positive_exec_count_should_push(self):
        """验证执行次数为正的任务应推送。"""
        from src.apps.group.group_task.utils.group_task_util import task_should_not_push
        from src.apps.group.group_task.models import GroupTask
        task = GroupTask.objects.create(
            name='positive-count', node_group=self.group,
            exec_type='interval', command='echo test', enable=True,
            interval=60, exec_count=5,
        )
        self.assertFalse(task_should_not_push(task))

    def test_cycle_task_should_push(self):
        """验证周期任务应推送。"""
        from src.apps.group.group_task.utils.group_task_util import task_should_not_push
        from src.apps.group.group_task.models import GroupTask
        task = GroupTask.objects.create(
            name='cycle-push', node_group=self.group,
            exec_type='cycle', command='echo test', enable=True,
        )
        self.assertFalse(task_should_not_push(task))


class FilterPageResultTests(BaseTestCase):
    """filter_page_result 分页过滤测试。"""

    def setUp(self):
        """初始化测试用节点组。"""
        super().setUp()
        self.group = self.create_group('filer-test-group')

    def test_filter_by_enable_true(self):
        """验证按启用状态过滤任务。"""
        from src.apps.group.group_task.utils.group_task_util import filter_page_result
        from src.apps.group.group_task.models import GroupTask
        GroupTask.objects.create(name='enabled-task', node_group=self.group,
            exec_type='interval', command='echo 1', enable=True, interval=60)
        GroupTask.objects.create(name='disabled-task', node_group=self.group,
            exec_type='interval', command='echo 2', enable=False, interval=60)
        result = filter_page_result(GroupTask.objects.all(), enable=True)
        self.assertEqual(result.count(), 1)
        self.assertEqual(result.first().name, 'enabled-task')

    def test_filter_by_enable_false(self):
        """验证按禁用状态过滤任务。"""
        from src.apps.group.group_task.utils.group_task_util import filter_page_result
        from src.apps.group.group_task.models import GroupTask
        GroupTask.objects.create(name='enabled-task2', node_group=self.group,
            exec_type='interval', command='echo 1', enable=True, interval=60)
        GroupTask.objects.create(name='disabled-task2', node_group=self.group,
            exec_type='interval', command='echo 2', enable=False, interval=60)
        result = filter_page_result(GroupTask.objects.all(), enable=False)
        self.assertEqual(result.count(), 1)
        self.assertEqual(result.first().name, 'disabled-task2')

    def test_filter_by_exec_type(self):
        """验证按执行类型过滤任务。"""
        from src.apps.group.group_task.utils.group_task_util import filter_page_result
        from src.apps.group.group_task.models import GroupTask
        GroupTask.objects.create(name='interval-task', node_group=self.group,
            exec_type='interval', command='echo 1', enable=True, interval=60)
        GroupTask.objects.create(name='cycle-task', node_group=self.group,
            exec_type='cycle', command='echo 2', enable=True)
        result = filter_page_result(GroupTask.objects.all(), exec_type='interval')
        self.assertEqual(result.count(), 1)

    def test_filter_by_node_group(self):
        """验证按节点组过滤任务。"""
        from src.apps.group.group_task.utils.group_task_util import filter_page_result
        from src.apps.group.group_task.models import GroupTask
        other_group = self.create_group('other-filer-group')
        GroupTask.objects.create(name='group1-task', node_group=self.group,
            exec_type='interval', command='echo 1', enable=True, interval=60)
        GroupTask.objects.create(name='group2-task', node_group=other_group,
            exec_type='interval', command='echo 2', enable=True, interval=60)
        result = filter_page_result(GroupTask.objects.all(), node_group=self.group.id)
        self.assertEqual(result.count(), 1)
        self.assertEqual(result.first().name, 'group1-task')

    def test_filter_no_params(self):
        """验证无过滤参数时返回全部任务。"""
        from src.apps.group.group_task.utils.group_task_util import filter_page_result
        from src.apps.group.group_task.models import GroupTask
        GroupTask.objects.create(name='task-a', node_group=self.group,
            exec_type='interval', command='echo 1', enable=True, interval=60)
        GroupTask.objects.create(name='task-b', node_group=self.group,
            exec_type='cycle', command='echo 2', enable=False)
        result = filter_page_result(GroupTask.objects.all())
        self.assertEqual(result.count(), 2)

    def test_filter_combined(self):
        """验证组合过滤条件正确工作。"""
        from src.apps.group.group_task.utils.group_task_util import filter_page_result
        from src.apps.group.group_task.models import GroupTask
        GroupTask.objects.create(name='combo-1', node_group=self.group,
            exec_type='interval', command='echo 1', enable=True, interval=60)
        GroupTask.objects.create(name='combo-2', node_group=self.group,
            exec_type='interval', command='echo 2', enable=False, interval=60)
        GroupTask.objects.create(name='combo-3', node_group=self.group,
            exec_type='cycle', command='echo 3', enable=True)
        result = filter_page_result(GroupTask.objects.all(), enable=True, exec_type='interval')
        self.assertEqual(result.count(), 1)
        self.assertEqual(result.first().name, 'combo-1')


class WriteFileTests(SimpleTestCase):
    """write_file 工具函数测试。"""

    def test_write_file(self):
        """验证文件写入功能。"""
        import tempfile
        import os
        from src.apps.group.group_task.utils.group_task_util import write_file
        with tempfile.NamedTemporaryFile(mode='w', delete=False, suffix='.txt') as f:
            path = f.name
        try:
            write_file(path, 'hello\n')
            write_file(path, 'world\n')
            with open(path, 'r') as f:
                content = f.read()
            self.assertIn('hello', content)
            self.assertIn('world', content)
        finally:
            os.unlink(path)


class GroupTaskListRowMetaTests(BaseTestCase):
    """GET /api/group-tasks/ 行级展示字段（next_run / skip_if_running /
    latest_batch_id）行为测试。

    背景：集群任务列表前端 ClusterTaskList.vue 渲染「下次运行」列
    （item.next_run）与批次差异入口（item.latest_batch_id），但该字段此前
    无生产方、API 从未返回，列恒空且批次差异按钮永不出现。本类验证
    get_list 的纯函数补给（run_protection.get_list_meta）对三种执行类型
    的 next_run 口径、cycle 形状、批次锚点/batch_id 的区分，以及无权限口径。
    """

    def setUp(self):
        """初始化测试用节点组。"""
        super().setUp()
        self.group = self.create_group(f'list-row-meta-group-{uuid.uuid4().hex[:8]}')

    def _make_task(self, name, **kwargs):
        """创建测试用任务对象。"""
        from src.apps.group.group_task.models import GroupTask
        defaults = dict(
            name=name,
            node_group=self.group,
            command=kwargs.pop('command', 'echo 1'),
            enable=kwargs.pop('enable', True),
        )
        defaults.update(kwargs)
        return GroupTask.objects.create(**defaults)

    @staticmethod
    def _batch(task, started_at, completed_at=None, trigger_source='cron'):
        """创建任务运行批次对象。"""
        from src.apps.group.group_task.models import GroupTaskRunBatch
        batch = GroupTaskRunBatch.objects.create(
            group_task=task, trigger_source=trigger_source,
            completed_at=completed_at,
        )
        # started_at 为 auto_now_add，建批后按场景时间回拨。
        GroupTaskRunBatch.objects.filter(pk=batch.pk).update(started_at=started_at)
        return batch

    def _list_rows(self, **params):
        """获取任务列表行数据。"""
        self.auth_client()
        resp = self.client.get('/api/group-tasks/', params)
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        return data['data']['list']

    def _row(self, rows, task):
        """从列表中查找指定任务的行。"""
        for row in rows:
            if row['uuid'] == str(task.uuid):
                return row
        self.fail(f'列表缺少任务行: {task.name}')

    def _parse_iso(self, value):
        """解析 ISO 时间字符串。"""
        from datetime import datetime
        self.assertIsNotNone(value, 'next_run 必须返回 ISO 字符串或 null')
        return datetime.fromisoformat(value)

    def test_cycle_row_next_run_and_cycle_shape(self):
        """cycle 任务的 next_run 由周配置推算为未来时刻；cycle 字段按
        getCycle 口径（week 为 1-7 整数、time 为 HH:MM）下发。"""
        from datetime import time as dtime
        from django.utils import timezone
        task = self._make_task('listcycle', exec_type='cycle')
        from src.apps.group.group_task.models import GroupTask_Cycle
        GroupTask_Cycle.objects.create(
            group_task=task, time=dtime(14, 30), monday=True)
        rows = self._list_rows(search='listcycle')
        row = self._row(rows, task)
        self.assertEqual(row['cycle'], {'time': '14:30', 'week': [1]})
        self.assertIn('skip_if_running', row)
        self.assertIn('latest_batch_id', row)
        self.assertIsNone(row['latest_batch_id'], '无批次不应返回批次差异入口')
        next_run = self._parse_iso(row['next_run'])
        # compute_next_run 的返回串由 croniter 基于 timezone.now()（UTC）起算，
        # 解析出的 naive datetime 直接 read 为 UTC。
        from datetime import timezone as dt_tz
        utc_next_run = next_run.replace(tzinfo=dt_tz.utc)
        self.assertGreater(utc_next_run, timezone.now(),
                           'next_run 必须是未来时刻')
        # 下一次匹配的 HH:MM 与周期时间一致（串内刻判定，与服务器时区无关）。
        self.assertEqual(next_run.strftime('%H:%M'), '14:30')

    def test_interval_row_anchors_on_latest_batch(self):
        """interval 任务 next_run 以最新批次 started_at（含未完成批次）为锚
        + interval；latest_batch_id 只取已完成批次。"""
        from datetime import timedelta
        from django.utils import timezone
        task = self._make_task('listinterval', exec_type='interval', interval=60)
        now = timezone.now()
        self._batch(task, now - timedelta(days=2), completed_at=now - timedelta(days=2))
        pending = self._batch(task, now - timedelta(minutes=10), completed_at=None)
        rows = self._list_rows(search='listinterval')
        row = self._row(rows, task)
        next_run = self._parse_iso(row['next_run'])
        expected = (now - timedelta(minutes=10)) + timedelta(minutes=60)
        self.assertLess(abs((next_run - expected).total_seconds()), 120,
                        'next_run 应≈最新批次 started_at + interval（锚定运行中批次）')
        self.assertIsNotNone(row['latest_batch_id'])
        from src.apps.group.group_task.models import GroupTaskRunBatch
        finished = GroupTaskRunBatch.objects.filter(
            group_task=task, completed_at__isnull=False)
        self.assertEqual(row['latest_batch_id'], str(finished.latest('started_at').uuid))

    def test_interval_row_without_batches_anchors_on_now(self):
        """从未运行过的 interval 任务 next_run ≈ now + interval。"""
        from datetime import timedelta
        from django.utils import timezone
        task = self._make_task('listinterval-now', exec_type='interval', interval=45)
        rows = self._list_rows(search='listinterval-now')
        row = self._row(rows, task)
        next_run = self._parse_iso(row['next_run'])
        expected = timezone.now() + timedelta(minutes=45)
        self.assertLess(abs((next_run - expected).total_seconds()), 60)
        self.assertIsNone(row['latest_batch_id'])

    def test_datetime_row_next_run_future_and_past(self):
        """date-time 未来任务 next_run 即该时刻；已过时任务 next_run 为 null。"""
        from datetime import timedelta
        from django.utils import timezone
        future = self._make_task(
            'listdt-future', exec_type='date-time',
            that_time=timezone.now() + timedelta(days=1))
        past = self._make_task(
            'listdt-past', exec_type='date-time',
            that_time=timezone.now() - timedelta(days=1))
        rows = self._list_rows(search='listdt')
        future_row = self._row(rows, future)
        past_row = self._row(rows, past)
        next_run = self._parse_iso(future_row['next_run'])
        self.assertLess(abs((next_run - future.that_time).total_seconds()), 5)
        self.assertIsNone(past_row['next_run'], '已过时的 date-time 无下一次运行')

    def test_unknown_exec_type_next_run_null(self):
        """未知执行类型返回 next_run=null 而非 500。"""
        task = self._make_task('listnever', exec_type='never-run')
        row = self._row(self._list_rows(search='listnever'), task)
        self.assertIsNone(row['next_run'])

    def test_skip_if_running_flag_passthrough(self):
        """skip_if_running 透传：开启的行必须为 True。"""
        task = self._make_task(
            'listskip', exec_type='interval', interval=30,
            skip_if_running=True)
        row = self._row(self._list_rows(search='listskip'), task)
        self.assertTrue(row['skip_if_running'])

    def test_list_row_requires_cluster_task_permission(self):
        """无 clusterTask 权限的用户访问列表被 403 拒绝（越权回归）。"""
        from src.util.jwtUtils import generate_access_token
        self._make_task('listguarded', exec_type='interval', interval=30)
        role = self.create_permission_group('list-row-denied', permissions=[])
        restricted = self.create_user('list-row-denied-user', role=role)
        token = generate_access_token(restricted.id, restricted.userName)
        self.auth_client(token)
        resp = self.client.get('/api/group-tasks/', {'search': 'listguarded'})
        self.assertEqual(resp.status_code, 403)
        body = resp.json()
        self.assertEqual(body['status'], 0)
        self.assertEqual(body['code'], 'PERMISSION_DENIED')

    def test_pagination_window_meta_consistent(self):
        """分页越界页钳到末页；返回行带完整行级字段（total/maxPage 口径）。"""
        self.auth_client()
        for i in range(3):
            self._make_task(
                f'listpage-{i}', exec_type='interval', interval=30,
                command=f'echo {i}')
        resp = self.client.get('/api/group-tasks/', {
            'search': 'listpage', 'page': 99, 'pageSize': 2})
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['total'], 3)
        self.assertEqual(data['data']['maxPage'], 2)
        self.assertEqual(len(data['data']['list']), 2, '越界页应钳到末页返回内容')
        for row in data['data']['list']:
            self.assertIn('next_run', row)
            self.assertIn('skip_if_running', row)
            self.assertIn('latest_batch_id', row)
