"""集群文件分发接口的 API 测试。"""
from types import SimpleNamespace
from unittest.mock import patch, MagicMock
from src.tests.base import BaseTestCase


HASH_A = 'a' * 64
HASH_B = 'b' * 64
HASH_C = 'c' * 64
HASH_D = 'd' * 64


class FileSendTests(BaseTestCase):
    """集群文件分发 V1 接口测试。"""

    def setUp(self):
        """准备测试集群。"""
        super().setUp()
        self.group = self.create_group('test-file-group')

    def test_legacy_upload_route_removed(self):
        """旧版上传路由应已移除并返回 404。"""
        self.auth_client()
        resp = self.client.post('/api/files/upload')
        self.assertEqual(resp.status_code, 404)

    def test_legacy_merge_route_removed(self):
        """旧版分片合并路由应已移除并返回 404。"""
        self.auth_client()
        resp = self.client.post('/api/files/upload/merge')
        self.assertEqual(resp.status_code, 404)

    @patch('src.apps.group.file_send.api.upload.file_exists_in_s3', return_value=True)
    def test_presign_upload_existing_object(self, mock_exists):
        """对象已存在时预签名上传应直接返回存在标记且不签发上传地址。"""
        self.auth_client()
        resp = self.client.post('/api/files/upload/presign', {
            'file_name': 'test.txt',
            'hash': HASH_A,
            'size': 12,
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertTrue(data['data']['exists'])
        self.assertIsNone(data['data']['upload_url'])
        self.assertEqual(data['data']['hash'], HASH_A)

    @patch('src.apps.group.file_send.api.upload.get_s3_object_info')
    def test_complete_upload_existing_object(self, mock_info):
        """完成上传时已存在对象应直接确认并返回原哈希。"""
        mock_info.return_value = SimpleNamespace(size=12)
        self.auth_client()
        resp = self.client.post('/api/files/upload/complete', {
            'file_name': 'test.txt',
            'hash': HASH_A,
            'size': 12,
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['hash'], HASH_A)

    def test_list_distribution_tasks(self):
        """分发任务列表应返回分页结构。"""
        self.auth_client()
        resp = self.client.get('/api/files/tasks')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('list', data['data'])
        self.assertIn('maxPage', data['data'])
        self.assertIn('currentPage', data['data'])

    def test_list_tasks_pagination(self):
        """分发任务列表分页参数应生效。"""
        self.auth_client()
        resp = self.client.get('/api/files/tasks', {'page': 1, 'pageSize': 5})
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['currentPage'], 1)

    @patch('src.apps.group.file_send.api.manager.GroupUtil')
    def test_create_distribution_task(self, mock_group_util):
        """创建分发任务应成功。"""
        mock_instance = MagicMock()
        mock_instance.get_node_list.return_value = []
        mock_instance.send_event_to_all_nodes.return_value = None
        mock_group_util.return_value = mock_instance
        self.auth_client()
        resp = self.client.post('/api/files/tasks', {
            'group_id': self.group.id,
            'files': [],
            'receive_directory': '/tmp/receive',
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

    def test_create_task_missing_fields(self):
        """集群不存在时创建任务应返回失败提示。"""
        self.auth_client()
        resp = self.client.post('/api/files/tasks', {
            'group_id': 999999,
            'files': [],
            'receive_directory': '/tmp',
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('集群不存在', self._get_message_text(data))

    @patch('src.apps.group.file_send.api.manager.GroupUtil')
    def test_get_task_detail(self, mock_group_util):
        """创建后应能查询任务详情。"""
        mock_instance = MagicMock()
        mock_instance.get_node_list.return_value = []
        mock_instance.send_event_to_all_nodes.return_value = None
        mock_group_util.return_value = mock_instance
        self.auth_client()
        create_resp = self.client.post('/api/files/tasks', {
            'group_id': self.group.id,
            'files': [],
            'receive_directory': '/tmp/receive',
        }, format='json')
        self.assertEqual(create_resp.status_code, 200)
        list_resp = self.client.get('/api/files/tasks')
        data = list_resp.json()
        if data['data']['list']:
            task_uuid = data['data']['list'][0]['uuid']
            resp = self.client.get(f'/api/files/tasks/{task_uuid}')
            self.assertEqual(resp.status_code, 200)
            resp_data = resp.json()
            self.assertEqual(resp_data['status'], 1)

    def test_download_file(self):
        """节点应能通过预签名地址下载分发文件。"""
        from src.apps.group.file_send.models import File_DistributionTask, FileDistribution_FileList
        from src.util.jwtUtils import generate_access_token

        node = self.create_node(name='file-download-node')
        node.group = self.group
        node.save(update_fields=['group'])
        task = File_DistributionTask.objects.create(
            group=self.group,
            receive_directory='/tmp/receive',
            creator=self.admin_user,
        )
        file_obj = FileDistribution_FileList.objects.create(
            file_hash=HASH_A,
            uploader=self.admin_user,
        )
        progress = File_DistributionTask.Progress.objects.create(
            node=node,
            status='Activity',
        )
        task.files.add(file_obj)
        task.progress.add(progress)

        # 节点 JWT 必须携带 node_token_version：认证会校验该 token 仍对应
        # 一个存在且凭据未轮换的节点（jwtUtils._validate_node_token_lifecycle）。
        from src.util.jwtUtils import node_token_version

        node_token = generate_access_token(
            user_id=0,
            username=node.name,
            is_node=True,
            node_uuid=str(node.uuid),
            node_token_version=node_token_version(str(node.uuid), node.token_hash),
        )
        self.client.credentials(HTTP_AUTHORIZATION=f'Bearer {node_token}')
        with (
            patch('src.apps.group.file_send.api.manager.file_exists_in_s3', return_value=True),
            patch(
                'src.apps.group.file_send.api.manager.get_presigned_url',
                return_value='https://objects.example.test/file',
            ),
        ):
            response = self.client.get(
                '/api/files/node/download',
                {'task': str(task.uuid), 'file': HASH_A},
            )

        self.assertEqual(response.status_code, 200)
        data = response.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['url'], 'https://objects.example.test/file')
        self.assertEqual(data['data']['file_name'], HASH_A)

    def test_get_task_file_name_missing_returns_none(self):
        """文件不在任务清单中时取文件名应返回 None。"""
        from src.apps.group.file_send.models import File_DistributionTask
        from src.apps.group.file_send.utils.taskUtils import get_task_file_name

        task = File_DistributionTask.objects.create(
            group=self.group,
            receive_directory='/tmp/receive',
            creator=self.admin_user,
        )

        self.assertIsNone(get_task_file_name(task, HASH_A))

    def test_get_task_detail_handles_missing_task_file_name(self):
        """任务详情在文件名缺失时应回退为哈希。"""
        from src.apps.group.file_send.models import File_DistributionTask, FileDistribution_FileList

        node = self.create_node(name='missing-file-name-node')
        task = File_DistributionTask.objects.create(
            group=self.group,
            receive_directory='/tmp/receive',
            creator=self.admin_user,
        )
        file_obj = FileDistribution_FileList.objects.create(
            file_hash=HASH_B,
            uploader=self.admin_user,
        )
        progress = File_DistributionTask.Progress.objects.create(
            node=node,
            status='Success',
        )
        progress.success_files.add(file_obj)
        task.files.add(file_obj)
        task.progress.add(progress)

        self.auth_client()
        resp = self.client.get(f'/api/files/tasks/{task.uuid}')

        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['file_list'][0]['file_name'], HASH_B)
        self.assertEqual(
            data['data']['progress'][node.name]['success_files'][0],
            HASH_B,
        )

    def test_v1_progress_sse_closes_db_connections_between_events(self):
        """进度 SSE 应在事件之间关闭旧数据库连接（V1）。"""
        from src.apps.group.file_send.models import File_DistributionTask

        node = self.create_node(name='sse-v1-node')
        task = File_DistributionTask.objects.create(
            group=self.group,
            receive_directory='/tmp/receive',
            creator=self.admin_user,
        )
        progress = File_DistributionTask.Progress.objects.create(
            node=node,
            status='Success',
        )
        task.progress.add(progress)

        self.auth_client()
        with patch('django.db.close_old_connections') as mock_close:
            resp = self.client.get(f'/api/files/tasks/{task.uuid}/progress')
            self.assertEqual(resp.status_code, 200)
            stream = iter(resp.streaming_content)
            first_event = next(stream).decode()
            second_event = next(stream).decode()

        self.assertIn('event: progress', first_event)
        self.assertIn('event: done', second_event)
        self.assertGreaterEqual(mock_close.call_count, 2)

    def test_v2_progress_sse_closes_db_connections_between_events(self):
        """进度 SSE 应在事件之间关闭旧数据库连接（V2）。"""
        from src.apps.group.file_send.models import (
            DistributionNodeProgress,
            DistributionTaskV2,
            FileBundle,
        )

        node = self.create_node(name='sse-v2-node')
        bundle = FileBundle.objects.create(name='sse-bundle', creator=self.admin_user)
        task = DistributionTaskV2.objects.create(
            group=self.group,
            bundle=bundle,
            receive_directory='/tmp/receive',
            status='completed',
            creator=self.admin_user,
        )
        DistributionNodeProgress.objects.create(
            task=task,
            node=node,
            status='success',
            downloaded_files=1,
            total_files=1,
        )

        self.auth_client()
        with patch('django.db.close_old_connections') as mock_close:
            resp = self.client.get(f'/api/files/tasks-v2/{task.uuid}/progress')
            self.assertEqual(resp.status_code, 200)
            stream = iter(resp.streaming_content)
            first_event = next(stream).decode()
            second_event = next(stream).decode()

        self.assertIn('event: progress', first_event)
        self.assertIn('event: done', second_event)
        self.assertGreaterEqual(mock_close.call_count, 2)

    @patch('src.apps.group.file_send.views.file_exists_in_s3', return_value=True)
    @patch('src.apps.group.file_send.services.file_send_service_v2.transaction.on_commit', side_effect=lambda func: func())
    @patch('src.apps.group.file_send.services.file_send_service_v2.TaskQueue.enqueue')
    def test_v2_create_task_accepts_uploaded_files_and_creates_bundle(self, mock_enqueue, mock_on_commit, mock_s3_exists):
        """创建任务应接受已上传文件并自动建包入队（V2）。"""
        from src.apps.group.file_send.models import DistributionTaskV2, FileBundle, FileBundleEntry
        from src.apps.group.manager.repositories.group_access_repository import GroupAccessRepository

        node = self.create_node(name='v2-create-node')
        GroupAccessRepository.add_membership(node, self.group)

        self.auth_client()
        from src.apps.core.guard.contracts import Outcome

        with patch(
            "src.apps.core.guard.services.entry.GuardEntry.submit",
            return_value=SimpleNamespace(outcome=Outcome.PASS, guard_id="guard-file-1"),
        ):
            resp = self.client.post('/api/files/tasks-v2', {
                'group_id': self.group.id,
                'receive_directory': '/tmp/deploy/v2',
                'files': [
                    {'file_name': 'v2.txt', 'hash': HASH_A, 'size': 12},
                ],
            }, format='json')

        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        task = DistributionTaskV2.objects.get(uuid=data['data']['uuid'])
        bundle = FileBundle.objects.get(uuid=data['data']['bundle_uuid'])
        self.assertEqual(task.bundle_id, bundle.uuid)
        self.assertEqual(bundle.file_count, 1)
        self.assertEqual(bundle.total_size, 12)
        self.assertEqual(
            list(FileBundleEntry.objects.filter(bundle=bundle).values_list('rel_path', 'file_hash', 'size')),
            [('v2.txt', HASH_A, 12)],
        )
        self.assertEqual(task.node_progress.count(), 1)
        mock_enqueue.assert_called_once()

    def test_v2_create_task_rejects_other_users_bundle(self):
        """普通用户不应能使用他人创建的文件包（V2）。"""
        from src.apps.group.file_send.models import FileBundle
        from src.apps.group.manager.models import GroupAccessPolicy
        from src.util.jwtUtils import generate_access_token

        bundle = FileBundle.objects.create(name='admin-bundle', creator=self.admin_user)
        role = self.create_role('file-send-v2-bundle-user-role', permissions=['clusterFileSend'])
        actor = self.create_user('file-send-v2-bundle-user', role=role)
        token = generate_access_token(actor.id, actor.userName)
        GroupAccessPolicy.objects.create(group=self.group, user=actor)

        self.auth_client(token)
        resp = self.client.post('/api/files/tasks-v2', {
            'group_id': self.group.id,
            'bundle_uuid': str(bundle.uuid),
            'receive_directory': '/tmp/deploy/v2',
        }, format='json')

        self.assertEqual(resp.status_code, 403)


class FileDistributionExtendedTests(BaseTestCase):
    """集群文件分发的边界与异常路径测试。"""

    def setUp(self):
        """准备测试集群。"""
        super().setUp()
        self.group = self.create_group('ext-file-group')

    def test_get_distribution_task_info_not_found(self):
        """查询不存在的任务应返回失败提示。"""
        self.auth_client()
        resp = self.client.get('/api/files/tasks/00000000-0000-0000-0000-000000000000')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('不存在', self._get_message_text(data))

    @patch('src.apps.group.file_send.api.manager.file_exists_in_s3', return_value=True)
    @patch('src.apps.group.file_send.api.manager.GroupUtil')
    def test_create_task_with_files(self, mock_group_util, mock_s3_exists):
        """携带已上传文件创建任务应成功。"""
        mock_instance = MagicMock()
        mock_instance.get_node_list.return_value = []
        mock_instance.send_event_to_all_nodes.return_value = None
        mock_group_util.return_value = mock_instance
        self.auth_client()
        resp = self.client.post('/api/files/tasks', {
            'group_id': self.group.id,
            'files': [{'file_name': 'test.txt', 'hash': HASH_B}],
            'receive_directory': '/tmp/receive',
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.group.file_send.api.manager.file_exists_in_s3', return_value=False)
    @patch('src.apps.group.file_send.api.manager.GroupUtil')
    def test_create_task_file_not_on_server(self, mock_group_util, mock_s3_exists):
        """文件不在 S3 存储时创建任务应失败。"""
        mock_instance = MagicMock()
        mock_instance.get_node_list.return_value = []
        mock_instance.send_event_to_all_nodes.return_value = None
        mock_group_util.return_value = mock_instance
        self.auth_client()
        resp = self.client.post('/api/files/tasks', {
            'group_id': self.group.id,
            'files': [{'file_name': 'missing.txt', 'hash': HASH_C}],
            'receive_directory': '/tmp/receive',
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('不存在', self._get_message_text(data))

    @patch('src.apps.group.file_send.api.manager.GroupUtil')
    def test_get_task_detail_after_create(self, mock_group_util):
        """创建后任务详情应可查询且 UUID 一致。"""
        mock_instance = MagicMock()
        mock_instance.get_node_list.return_value = []
        mock_instance.send_event_to_all_nodes.return_value = None
        mock_group_util.return_value = mock_instance
        self.auth_client()
        create_resp = self.client.post('/api/files/tasks', {
            'group_id': self.group.id,
            'files': [],
            'receive_directory': '/tmp/detail',
        }, format='json')
        self.assertEqual(create_resp.status_code, 200)
        list_resp = self.client.get('/api/files/tasks')
        data = list_resp.json()
        self.assertEqual(data['status'], 1)
        if data['data']['list']:
            task_uuid = data['data']['list'][0]['uuid']
            info_resp = self.client.get(f'/api/files/tasks/{task_uuid}')
            info_data = info_resp.json()
            self.assertEqual(info_data['status'], 1)
            self.assertEqual(str(info_data['data']['uuid']), str(task_uuid))

    @patch('src.apps.group.file_send.api.manager.GroupUtil')
    def test_list_tasks_with_data(self, mock_group_util):
        """多条任务时分页列表应正确截断。"""
        mock_instance = MagicMock()
        mock_instance.get_node_list.return_value = []
        mock_instance.send_event_to_all_nodes.return_value = None
        mock_group_util.return_value = mock_instance
        self.auth_client()
        for i in range(3):
            self.client.post('/api/files/tasks', {
                'group_id': self.group.id,
                'files': [],
                'receive_directory': f'/tmp/list-{i}',
            }, format='json')
        resp = self.client.get('/api/files/tasks', {'page': 1, 'pageSize': 2})
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertLessEqual(len(data['data']['list']), 2)

    def test_create_task_invalid_json(self):
        """非法 JSON 请求体应返回解析失败。"""
        self.auth_client()
        resp = self.client.post('/api/files/tasks',
            data='not json',
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], -1)

    @patch('src.apps.group.file_send.api.manager.GroupUtil')
    def test_create_task_with_nodes_online_and_offline(self, mock_group_util):
        """节点在线状态混合时创建任务应成功。"""
        from src.apps.node_manager.models import Node_BaseInfo
        mock_instance = MagicMock()
        online_node = self.create_node(name='online-distro-node')
        Node_BaseInfo.objects.create(node=online_node, online=True, system='Linux', architecture='x86_64')
        offline_node = self.create_node(name='offline-distro-node')
        Node_BaseInfo.objects.create(node=offline_node, online=False, system='Linux', architecture='x86_64')
        no_info_node = self.create_node(name='noinfo-distro-node')
        mock_instance.get_node_list.return_value = [online_node, offline_node, no_info_node]
        mock_instance.send_event_to_all_nodes.return_value = None
        mock_group_util.return_value = mock_instance
        self.auth_client()
        resp = self.client.post('/api/files/tasks', {
            'group_id': self.group.id,
            'files': [],
            'receive_directory': '/tmp/test',
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 1)

    def test_get_distribution_task_info_missing_param(self):
        """任务标识缺失时查询详情应返回失败提示。"""
        self.auth_client()
        resp = self.client.get('/api/files/tasks/00000000-0000-0000-0000-000000000000')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('不存在', self._get_message_text(data))

    @patch('src.apps.group.file_send.api.manager.GroupUtil')
    def test_list_tasks_progress_counts(self, mock_group_util):
        """任务列表应携带各状态进度计数。"""
        mock_instance = MagicMock()
        mock_instance.get_node_list.return_value = []
        mock_instance.send_event_to_all_nodes.return_value = None
        mock_group_util.return_value = mock_instance
        self.auth_client()
        self.client.post('/api/files/tasks', {
            'group_id': self.group.id,
            'files': [],
            'receive_directory': '/tmp/progress',
        }, format='json')
        resp = self.client.get('/api/files/tasks')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        if data['data']['list']:
            task = data['data']['list'][0]
            self.assertIn('progress', task)
            self.assertIn('activity', task['progress'])
            self.assertIn('success', task['progress'])
            self.assertIn('failure', task['progress'])
            self.assertIn('offline', task['progress'])

    @patch('src.apps.group.file_send.api.manager.file_exists_in_s3', return_value=True)
    @patch('src.apps.group.file_send.api.manager.GroupUtil')
    def test_create_task_with_multiple_files(self, mock_group_util, mock_s3_exists):
        """多文件创建任务应成功。"""
        mock_instance = MagicMock()
        mock_instance.get_node_list.return_value = []
        mock_instance.send_event_to_all_nodes.return_value = None
        mock_group_util.return_value = mock_instance
        self.auth_client()
        hashes = []
        for i, h in enumerate([HASH_A, HASH_B, HASH_C]):
            hashes.append({'file_name': f'file_{i}.txt', 'hash': h})
        resp = self.client.post('/api/files/tasks', {
            'group_id': self.group.id,
            'files': hashes,
            'receive_directory': '/tmp/multi',
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 1)

    @patch('src.apps.group.file_send.api.manager.file_exists_in_s3', return_value=True)
    @patch('src.apps.group.file_send.api.manager.GroupUtil')
    def test_get_task_detail_file_list(self, mock_group_util, mock_s3_exists):
        """任务详情文件列表应包含对应哈希。"""
        mock_instance = MagicMock()
        mock_instance.get_node_list.return_value = []
        mock_instance.send_event_to_all_nodes.return_value = None
        mock_group_util.return_value = mock_instance
        self.auth_client()
        self.client.post('/api/files/tasks', {
            'group_id': self.group.id,
            'files': [{'file_name': 'detail.txt', 'hash': HASH_D}],
            'receive_directory': '/tmp/detail',
        }, format='json')
        list_resp = self.client.get('/api/files/tasks')
        data = list_resp.json()
        if data['data']['list']:
            task_uuid = data['data']['list'][0]['uuid']
            info_resp = self.client.get(f'/api/files/tasks/{task_uuid}')
            info_data = info_resp.json()
            self.assertEqual(info_data['status'], 1)
            self.assertIn('file_list', info_data['data'])
            if info_data['data']['file_list']:
                self.assertEqual(info_data['data']['file_list'][0]['hash'], HASH_D)

    @patch('src.apps.group.file_send.api.manager.GroupUtil')
    def test_create_task_group_with_leader(self, mock_group_util):
        """含主节点的集群创建任务应成功并回显集群信息。"""
        mock_instance = MagicMock()
        node = self.create_node(name='leader-node')
        mock_instance.get_node_list.return_value = [node]
        mock_instance.send_event_to_all_nodes.return_value = None
        mock_group_util.return_value = mock_instance
        self.auth_client()
        resp = self.client.post('/api/files/tasks', {
            'group_id': self.group.id,
            'files': [],
            'receive_directory': '/tmp/leader',
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        list_resp = self.client.get('/api/files/tasks')
        list_data = list_resp.json()
        if list_data['data']['list']:
            task = list_data['data']['list'][0]
            self.assertEqual(task['group']['id'], self.group.id)
            self.assertIn('creator', task)
            self.assertIn('ctime', task)


class FileDistributionV1ScaleTests(BaseTestCase):
    """批量文件分发仍通过 V1 API 维护节点状态与同内容异名文件。"""

    @patch('src.apps.group.file_send.api.manager.file_exists_in_s3', return_value=True)
    @patch('src.apps.group.manager.utils.groupUtil.GroupUtil.send_event_to_all_nodes')
    def test_create_queries_bounded_at_cluster_scale(self, dispatch, exists):
        from collections import Counter
        from time import perf_counter
        from django.db import connection
        from django.test.utils import CaptureQueriesContext
        from src.apps.group.file_send.models import File_DistributionTask, FileDistribution_FileList
        from src.apps.group.manager.models import NodeGroupMembership
        from src.apps.node_manager.models import Node, Node_BaseInfo

        self.auth_client()
        query_counts = []
        head_counts = []
        for number in (1, 20, 300):
            group = self.create_group(f'scale-{number}')
            nodes = Node.objects.bulk_create([
                Node(name=f'scale-{number}-{index}', creator=self.admin_user,
                     token_hash=f'hash-{number}-{index}', token_salt=f'salt-{number}-{index}')
                for index in range(number)
            ])
            NodeGroupMembership.objects.bulk_create([
                NodeGroupMembership(group=group, node=node) for node in nodes
            ])
            Node_BaseInfo.objects.bulk_create([
                Node_BaseInfo(node=node, online=(index % 3 == 0))
                for index, node in enumerate(nodes) if index % 3 != 2
            ])
            hashes = [f'{number * 100 + index:064x}' for index in range(10)]
            old = FileDistribution_FileList.objects.create(file_hash=hashes[0], uploader=self.regular_user)
            files = [{'file_name': f'file-{index}.txt', 'hash': key} for index, key in enumerate(hashes)]
            files.extend([{'file_name': 'alias.txt', 'hash': hashes[0]}, {'file_name': 'alias2.txt', 'hash': hashes[1]}])
            exists.reset_mock()
            dispatch.reset_mock()
            started = perf_counter()
            with CaptureQueriesContext(connection) as queries:
                response = self.client.post('/api/files/tasks', {
                    'group_id': group.id, 'files': files, 'receive_directory': '/tmp/receive'
                }, format='json')
            elapsed_ms = (perf_counter() - started) * 1000
            assert response.status_code == 200, response.json()
            assert response.json()['status'] == 1, response.json()
            task = File_DistributionTask.objects.get(group=group)
            expected = Counter('Activity' if i % 3 == 0 else 'Offline' if i % 3 == 1 else 'Failure'
                               for i in range(number))
            assert Counter(task.progress.values_list('status', flat=True)) == expected
            assert set(task.files.values_list('file_hash', flat=True)) == set(hashes)
            assert FileDistribution_FileList.FileName.objects.filter(task=task).count() == len(files)
            assert set(old.file_name.filter(task=task).values_list('name', flat=True)) == {'file-0.txt', 'alias.txt'}
            old.refresh_from_db()
            assert old.uploader_id == self.regular_user.id
            dispatch.assert_called_once()
            assert dispatch.call_args.args[1]['files'] == files
            query_counts.append(len(queries))
            head_counts.append(exists.call_count)
            print(f'V1 n={number} SQL={len(queries)} heads={exists.call_count} ms={elapsed_ms:.2f}')
        assert query_counts[-1] <= query_counts[0] + 12, query_counts
        assert head_counts == [10, 10, 10], head_counts

    def test_unauthorized_group_rejected_before_storage_or_mutation(self):
        from src.apps.group.file_send.models import File_DistributionTask
        from src.util.jwtUtils import generate_access_token

        group = self.create_group('unauthorized-v1-group')
        role = self.create_role('file-v1-permission-role', permissions=['clusterFileSend'])
        actor = self.create_user('file-v1-no-group-access', role=role)
        self.auth_client(generate_access_token(actor.id, actor.userName))
        with patch('src.apps.group.file_send.api.manager.file_exists_in_s3') as exists, \
             patch('src.apps.group.manager.utils.groupUtil.GroupUtil.send_event_to_all_nodes') as dispatch:
            response = self.client.post('/api/files/tasks', {
                'group_id': group.id, 'files': [{'file_name': 'a.txt', 'hash': HASH_A}],
                'receive_directory': '/tmp/receive',
            }, format='json')
        assert response.status_code == 403
        assert not File_DistributionTask.objects.filter(group=group).exists()
        exists.assert_not_called()
        dispatch.assert_not_called()

    def test_association_error_rolls_back_task_and_progress(self):
        from django.db import DatabaseError, connection
        from src.apps.group.file_send.models import File_DistributionTask, FileDistribution_FileList
        from src.apps.group.manager.models import NodeGroupMembership

        self.auth_client()
        group = self.create_group('rollback-v1-group')
        node = self.create_node(name='rollback-v1-node')
        NodeGroupMembership.objects.create(group=group, node=node)

        def fail_name_insert(execute, sql, params, many, context):
            if 'INSERT INTO "file_distribution:file_name"' in sql:
                raise DatabaseError('fixture rejects file name INSERT')
            return execute(sql, params, many, context)

        with patch('src.apps.group.file_send.api.manager.file_exists_in_s3', return_value=True), \
             patch('src.apps.group.manager.utils.groupUtil.GroupUtil.send_event_to_all_nodes') as dispatch, \
             connection.execute_wrapper(fail_name_insert):
            self.client.raise_request_exception = False
            response = self.client.post('/api/files/tasks', {
                'group_id': group.id, 'files': [{'file_name': 'a.txt', 'hash': HASH_A}],
                'receive_directory': '/tmp/receive',
            }, format='json')
        assert response.status_code >= 400 or response.json()['status'] != 1
        assert not File_DistributionTask.objects.filter(group=group).exists()
        assert not File_DistributionTask.Progress.objects.filter(node=node).exists()
        assert not FileDistribution_FileList.objects.filter(file_hash=HASH_A).exists()
        dispatch.assert_not_called()
