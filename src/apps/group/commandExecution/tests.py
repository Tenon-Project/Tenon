"""集群命令执行接口的 API 测试。"""
import os
import asyncio
import uuid
from unittest.mock import patch, MagicMock, AsyncMock
from src.tests.base import BaseTestCase


class CommandExecTests(BaseTestCase):
    """集群命令执行 API 测试。"""

    def setUp(self):
        """准备测试集群。"""
        super().setUp()
        self.group = self.create_group('test-exec-group')

    def _post_command(self, payload):
        """完成 Guard 确认挑战后携带一次性回执提交命令。"""
        response = self.client.post('/api/execute/', payload, format='json')
        if response.status_code != 428:
            return response
        challenge = response.json()['data']
        self.assertEqual(challenge['outcome'], 'confirm')
        from src.apps.core.guard.services.entry import GuardEntry

        receipt = GuardEntry().confirm(
            challenge['challenge_id'],
            actor_user_id=self.admin_user.id,
        )
        return self.client.post(
            '/api/execute/',
            payload,
            format='json',
            HTTP_X_GUARD_RECEIPT=receipt.token,
        )

    def test_list_results(self):
        """命令执行结果列表应返回分页结构。"""
        self.auth_client()
        resp = self.client.get('/api/execute/')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('list', data['data'])
        self.assertIn('maxPage', data['data'])
        self.assertIn('currentPage', data['data'])

    def test_list_results_pagination(self):
        """结果列表分页参数应生效。"""
        self.auth_client()
        resp = self.client.get('/api/execute/', {'page': 1, 'pageSize': 5})
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['currentPage'], 1)

    @patch('src.apps.group.commandExecution.api.execute.TaskQueue.enqueue')
    def test_create_task(self, mock_enqueue):
        """创建命令任务应落库并入队 command_dispatch。"""
        from src.apps.group.commandExecution.models import ClusterExecute

        self.auth_client()
        with self.captureOnCommitCallbacks(execute=True):
            resp = self._post_command({
                'node_group': self.group.id,
                'shell': 'echo hello',
                'base_path': '/tmp',
            })
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['task_uuid'], data['data']['uuid'])
        self.assertTrue(data['data']['task_uuid'])
        self.assertTrue(ClusterExecute.objects.filter(uuid=data['data']['task_uuid']).exists())
        command_calls = [
            call for call in mock_enqueue.call_args_list
            if call.kwargs.get('queue') == 'command_dispatch'
        ]
        self.assertEqual(len(command_calls), 1)
        self.assertEqual(command_calls[0].kwargs['task_type'], 'command.execute')

    @patch('src.apps.group.commandExecution.api.execute.TaskQueue.enqueue')
    def test_create_task_missing_fields(self, mock_enqueue):
        """参数不完整时创建任务应失败且不入队。"""
        self.auth_client()
        with self.captureOnCommitCallbacks(execute=True):
            resp = self.client.post('/api/execute/', {
                'node_group': self.group.id,
            }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('参数不完整', self._get_message_text(data))
        mock_enqueue.assert_not_called()

    @patch('src.apps.group.commandExecution.api.execute.TaskQueue.enqueue')
    def test_get_task_info(self, mock_enqueue):
        """创建后应能查询任务详情。"""
        self.auth_client()
        with self.captureOnCommitCallbacks(execute=True):
            create_resp = self._post_command({
                'node_group': self.group.id,
                'shell': 'echo test',
            })
        self.assertEqual(create_resp.status_code, 200)
        list_resp = self.client.get('/api/execute/')
        data = list_resp.json()
        if data['data']['list']:
            task_uuid = data['data']['list'][0]['uuid']
            resp = self.client.get(f'/api/execute/{task_uuid}')
            self.assertEqual(resp.status_code, 200)
            resp_data = resp.json()
            self.assertEqual(resp_data['status'], 1)

    @patch('src.apps.group.commandExecution.api.execute.TaskQueue.enqueue')
    @patch('src.apps.group.commandExecution.api.execute.verify_otp_for_request', return_value=True)
    def test_delete_task_requires_otp(self, mock_otp, mock_enqueue):
        """删除任务在 OTP 校验通过时应成功。"""
        self.auth_client()
        with self.captureOnCommitCallbacks(execute=True):
            self._post_command({
                'node_group': self.group.id,
                'shell': 'echo delete_test',
            })
        list_resp = self.client.get('/api/execute/')
        data = list_resp.json()
        if data['data']['list']:
            task_uuid = data['data']['list'][0]['uuid']
            resp = self.client.delete(f'/api/execute/{task_uuid}')
            self.assertEqual(resp.status_code, 200)
            resp_data = resp.json()
            self.assertEqual(resp_data['status'], 1)

    @patch('src.apps.group.commandExecution.api.execute.TaskQueue.enqueue')
    def test_get_node_results(self, mock_enqueue):
        """应能查询节点执行结果列表。"""
        self.auth_client()
        with self.captureOnCommitCallbacks(execute=True):
            self._post_command({
                'node_group': self.group.id,
                'shell': 'echo result_test',
            })
        list_resp = self.client.get('/api/execute/')
        data = list_resp.json()
        if data['data']['list']:
            task_uuid = data['data']['list'][0]['uuid']
            resp = self.client.get(f'/api/execute/{task_uuid}/results')
            self.assertEqual(resp.status_code, 200)
            resp_data = resp.json()
            self.assertEqual(resp_data['status'], 1)

    @patch('src.apps.group.commandExecution.api.execute.TaskQueue.enqueue')
    def test_get_result_output(self, mock_enqueue):
        """应能访问单条结果输出。"""
        self.auth_client()
        with self.captureOnCommitCallbacks(execute=True):
            self._post_command({
                'node_group': self.group.id,
                'shell': 'echo output_test',
            })
        list_resp = self.client.get('/api/execute/')
        data = list_resp.json()
        if data['data']['list']:
            task_uuid = data['data']['list'][0]['uuid']
            resp = self.client.get(f'/api/execute/{task_uuid}/result')
            self.assertEqual(resp.status_code, 200)

    @patch('src.apps.group.commandExecution.api.execute.TaskQueue.enqueue')
    def test_download_result(self, mock_enqueue):
        """结果下载接口应可访问。"""
        self.auth_client()
        with self.captureOnCommitCallbacks(execute=True):
            self._post_command({
                'node_group': self.group.id,
                'shell': 'echo download_test',
            })
        list_resp = self.client.get('/api/execute/')
        data = list_resp.json()
        if data['data']['list']:
            task_uuid = data['data']['list'][0]['uuid']
            resp = self.client.get(f'/api/execute/{task_uuid}/download')
            self.assertIn(resp.status_code, [200, 400])

    def test_get_node_results_marks_interrupted_as_failure(self):
        """中断结果（status_code=-1）应标记为失败。"""
        from src.apps.group.commandExecution.models import ClusterExecute, ClusterExecuteResult
        from src.apps.group.manager.repositories.node_membership_repository import node_membership_repo

        node = self.create_node(name='interrupted-node')
        node_membership_repo.add_node_to_group(node, self.group, primary=True)
        task = ClusterExecute.objects.create(group=self.group, user=self.admin_user, shell='echo test')
        ClusterExecuteResult.objects.create(node=node, task=task, status_code=-1)

        self.auth_client()
        resp = self.client.get(f'/api/execute/{task.uuid}/results')

        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertFalse(data['data'][0]['success'])
        self.assertEqual(data['data'][0]['status_code'], -1)

    def test_get_result_requires_database_result_record(self):
        """仅有磁盘结果文件而库中无记录时应返回不存在。"""
        result_uuid = uuid.uuid4()
        save_dir = __import__('django.apps').apps.apps.get_app_config('node_manager').group_command_result_save_dir
        path = os.path.join(save_dir, str(result_uuid))
        os.makedirs(os.path.dirname(path), exist_ok=True)
        with open(path, 'w', encoding='utf-8') as f:
            f.write('secret')

        self.auth_client()
        resp = self.client.get(f'/api/execute/{result_uuid}/result')

        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('不存在', self._get_message_text(data))

    def test_get_result_rejects_path_like_uuid(self):
        """路径形态的 UUID 不应导致服务端错误。"""
        self.auth_client()
        resp = self.client.get('/api/execute/../../settings.py/result')
        self.assertNotEqual(resp.status_code, 500)

    def test_stream_and_retry_require_command_capabilities_before_object_access(self):
        """无命令权限的用户访问流式与重试接口应被拒绝。"""
        from src.apps.group.commandExecution.models import ClusterExecute
        from src.apps.group.manager.models import GroupAccessPolicy
        from src.util.jwtUtils import generate_access_token

        task = ClusterExecute.objects.create(
            group=self.group,
            user=self.admin_user,
            shell='echo protected',
        )
        role = self.create_role(
            'cluster-task-without-command-capabilities',
            permissions=['clusterTask', 'cluster.group.read'],
        )
        reader = self.create_user('cluster-task-limited-user', role=role)
        GroupAccessPolicy.objects.create(group=self.group, user=reader)
        self.auth_client(generate_access_token(reader.id, reader.userName))

        stream = self.client.get(f'/api/execute/{task.uuid}/stream')
        retry = self.client.post(f'/api/execute/{task.uuid}/retry-failed', {}, format='json')

        self.assertEqual(stream.status_code, 403)
        self.assertEqual(retry.status_code, 403)

    def test_stream_rejects_task_with_missing_group_boundary(self):
        """任务所属集群不可见时流式接口应返回 404。"""
        from types import SimpleNamespace

        task_id = uuid.uuid4()
        self.auth_client()
        with patch(
            'src.apps.group.commandExecution.services.execute_service.ExecuteService.get_task_progress',
            return_value=SimpleNamespace(uuid=task_id, group_id=999999),
        ):
            response = self.client.get(f'/api/execute/{task_id}/stream')

        self.assertEqual(response.status_code, 404)

    def test_runtime_publishes_output_event_via_async_helper(self):
        """上报输出应经异步助手发布命令输出事件。"""
        from src.apps.group.commandExecution.utils import group_command_manager as manager_module
        from src.apps.group.commandExecution.utils.group_command_manager import GroupCommandManager
        from src.apps.group.group_task.utils import group_task_util
        from src.apps.group.events import ClusterEventTypes

        async def fake_check(self, data):
            """替身实现：始终通过命令校验。"""
            return True

        manager = GroupCommandManager("node-async-1")
        result_uuid = group_task_util.by_key_get_uuid("task-async-1node-async-1")
        manager._GroupCommandManager__map[str(result_uuid)] = {
            'file_path': '/tmp/group-command-runtime-test',
            'data': {'uuid': 'task-async-1'},
        }

        with patch.object(GroupCommandManager, '_check', fake_check), \
                patch('src.apps.group.commandExecution.utils.group_command_manager.group_task_util.write_file'), \
                patch.object(
                    manager_module,
                    '_publish_cluster_command_event_async',
                    new_callable=AsyncMock,
                ) as publish:
            asyncio.run(manager.runtime({'uuid': 'task-async-1', 'line': 'hello'}))

        publish.assert_awaited_once_with(
            ClusterEventTypes.CLUSTER_COMMAND_OUTPUT,
            'task-async-1',
            'node-async-1',
            {'line': 'hello'},
        )

    def test_stop_publishes_canonical_completed_event_via_async_helper(self):
        """停止收尾应发布规范化的命令完成事件。"""
        from src.apps.group.commandExecution.utils import group_command_manager as manager_module
        from src.apps.group.commandExecution.utils.group_command_manager import GroupCommandManager
        from src.apps.group.group_task.utils import group_task_util
        from src.apps.group.events import ClusterEventTypes

        async def fake_check(self, data):
            """替身实现：始终通过命令校验。"""
            return True

        manager = GroupCommandManager("node-async-2")
        result_uuid = group_task_util.by_key_get_uuid("task-async-2node-async-2")
        manager._GroupCommandManager__map[str(result_uuid)] = {
            'file_path': '/tmp/group-command-stop-test',
            'data': {'uuid': 'task-async-2'},
        }

        with patch.object(GroupCommandManager, '_check', fake_check), \
                patch('src.apps.group.commandExecution.utils.group_command_manager.group_task_util.write_file'), \
                patch.object(
                    manager_module.ClusterExecuteResult.objects,
                    'aupdate_or_create',
                    new_callable=AsyncMock,
                ), \
                patch.object(
                    manager_module.Node.objects,
                    'aget',
                    new_callable=AsyncMock,
                    return_value=MagicMock(),
                ), \
                patch.object(
                    manager_module.ClusterExecute.objects,
                    'aget',
                    new_callable=AsyncMock,
                    return_value=MagicMock(),
                ), \
                patch.object(
                    manager_module,
                    '_publish_cluster_command_event_async',
                    new_callable=AsyncMock,
                ) as publish:
            asyncio.run(manager.stop({
                'uuid': 'task-async-2',
                'code': 0,
                'timestamp': '2026-07-03T00:00:00Z',
                'duration_ms': 25,
            }))

        publish.assert_awaited_once_with(
            ClusterEventTypes.CLUSTER_COMMAND_COMPLETED,
            'task-async-2',
            'node-async-2',
            {
                'code': 0,
                'error': None,
                'timestamp': '2026-07-03T00:00:00Z',
            },
        )
