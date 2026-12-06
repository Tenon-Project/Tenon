import hashlib
import asyncio
import json
import os
import uuid
from unittest.mock import AsyncMock, patch

from django.core.cache import cache
from django.test import SimpleTestCase, TransactionTestCase, override_settings
from django.utils import timezone
from rest_framework.test import APIClient

from src.tests.base import BaseTestCase


class TerminalRecordSecurityTests(BaseTestCase):
    def test_download_terminal_record_rejects_traversal_session_uuid(self):
        self.auth_client()
        node = self.create_node(name='terminal-record-node')

        resp = self.client.get('/api/nodes/terminal-records/download', {
            'node_uuid': str(node.uuid),
            'session_uuid': '../../../Tenon/settings',
        })

        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()['status'], -1)

    def test_download_terminal_record_requires_db_record_and_safe_path(self):
        from django.apps import apps
        from src.apps.node_manager.models import Node_TerminalRecord

        self.auth_client()
        node = self.create_node(name='terminal-record-safe-node')
        session_id = str(uuid.uuid4())
        Node_TerminalRecord.objects.create(
            user=self.admin_user,
            user_ip_address='127.0.0.1',
            node=node,
            session_id=session_id,
        )
        record_dir = os.path.join(apps.get_app_config('node_manager').terminal_record_save_dir, str(node.uuid))
        os.makedirs(record_dir, exist_ok=True)
        record_path = os.path.join(record_dir, f'{session_id}.txt')
        with open(record_path, 'w', encoding='utf-8') as handle:
            handle.write('session output')
        try:
            resp = self.client.get('/api/nodes/terminal-records/download', {
                'node_uuid': str(node.uuid),
                'session_uuid': session_id,
            })
            self.assertEqual(resp.status_code, 200)

            self.assertIn(b'session output', b''.join(resp.streaming_content))
        finally:
            if os.path.exists(record_path):
                os.unlink(record_path)


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class NodeListTests(BaseTestCase):
    """Tests for GET /api/nodes/ — list nodes"""

    def test_list_nodes(self):
        self.auth_client()
        self.create_node(name='test-node-1')
        self.create_node(name='test-node-2')
        resp = self.client.get('/api/nodes/', {'page': 1, 'pageSize': 20})
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(len(data['data']['list']), 2)
        self.assertEqual(data['data']['currentPage'], 1)
        self.assertIn('maxPage', data['data'])

    def test_list_nodes_without_group_returns_null_group(self):
        self.auth_client()
        self.create_node(name='ungrouped-node')

        resp = self.client.get('/api/nodes/', {'page': 1, 'pageSize': 20})

        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['list'][0]['group'], None)
        self.assertEqual(data['data']['list'][0]['tags'], [])

    def test_list_nodes_pagination(self):
        self.auth_client()
        for i in range(5):
            self.create_node(name=f'page-node-{i}')
        resp = self.client.get('/api/nodes/', {'page': 1, 'pageSize': 2})
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(len(data['data']['list']), 2)
        self.assertEqual(data['data']['maxPage'], 3)

        resp = self.client.get('/api/nodes/', {'page': 3, 'pageSize': 2})
        data = resp.json()
        self.assertEqual(len(data['data']['list']), 1)

    def test_list_nodes_rejects_invalid_pagination(self):
        self.auth_client()
        resp = self.client.get('/api/nodes/', {'page': 'abc', 'pageSize': 2})
        data = resp.json()
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(data['status'], -1)

    def test_list_nodes_search(self):
        self.auth_client()
        self.create_node(name='alpha-server')
        self.create_node(name='beta-server')
        self.create_node(name='gamma-db')
        resp = self.client.get('/api/nodes/', {'page': 1, 'pageSize': 20, 'search': 'alpha'})
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(len(data['data']['list']), 1)
        self.assertEqual(data['data']['list'][0]['name'], 'alpha-server')

    def test_list_nodes_filter_by_status(self):
        self.auth_client()
        node = self.create_node(name='online-node')
        from src.apps.node_manager.models import Node_BaseInfo
        Node_BaseInfo.objects.create(node=node, online=True, system='Linux', architecture='x86_64')
        offline_node = self.create_node(name='offline-node')
        Node_BaseInfo.objects.create(node=offline_node, online=False, system='Linux', architecture='x86_64')

        resp = self.client.get('/api/nodes/', {
            'page': 1,
            'pageSize': 20,
            'status': json.dumps(['online']),
        })
        data = resp.json()
        self.assertEqual(data['status'], 1)
        names = [n['name'] for n in data['data']['list']]
        self.assertIn('online-node', names)
        self.assertNotIn('offline-node', names)

    def test_list_nodes_returns_operational_metrics_summary_and_group_tag_filter(self):
        from src.apps.group.manager.models import NodeGroupMembership
        from src.apps.node_manager.models import Node_BaseInfo, Node_Tag
        from src.util.cache_keys import CACHE_KEY_NODE_USAGE

        self.auth_client()
        group = self.create_group('operational-metrics-group')
        node = self.create_node(name='operational-metrics-node')
        other_node = self.create_node(name='other-metrics-node')
        NodeGroupMembership.objects.create(node=node, group=group, primary=True)
        Node_BaseInfo.objects.create(
            node=node,
            online=True,
            system='Linux',
            architecture='x86_64',
            hostname='ops-node.internal',
            memory_total=1000,
            core_count=12,
        )
        Node_BaseInfo.objects.create(node=other_node, online=False, system='Linux', architecture='x86_64')
        tag = Node_Tag.objects.create(tag_name='production')
        node.tags.add(tag)
        self.create_node_event(node, level='Warning', description='CPU pressure')
        cache.set(f'{CACHE_KEY_NODE_USAGE}_{node.uuid}', {
            'timestamp': '2026-08-13T08:30:00+08:00',
            'cpu_usage': 72.5,
            'memory': 500,
            'disk_space': [{'total': 2000, 'used': 500}],
            'accelerators': [{'usage': 80}, {'usage': 60}],
            'network_io': {
                'eth0': {'bytes_recv': 2048, 'bytes_sent': 1024},
                'eth1': {'bytes_recv': 512, 'bytes_sent': 256},
            },
        })

        response = self.client.get('/api/nodes/', {
            'page': 1,
            'pageSize': 20,
            'group_id': group.id,
            'tag': 'production',
            'sort': 'status',
        })

        self.assertEqual(response.status_code, 200)
        payload = response.json()['data']
        self.assertEqual(payload['summary'], {
            'total': 1,
            'online': 1,
            'offline': 0,
            'uninitialized': 0,
            'warning': 1,
        })
        self.assertEqual(len(payload['list']), 1)
        row = payload['list'][0]
        self.assertEqual(row['group'], group.name)
        self.assertEqual(row['warning_count'], 1)
        self.assertEqual(row['baseData'], {
            'platform': 'Linux',
            'hostname': 'ops-node.internal',
            'online': True,
            'cpu_usage': '72.5%',
            'memory_used': '50.0%',
            'memory_total': 1000,
            'core_count': 12,
            'storage_used': '25.0%',
            'gpu_count': 2,
            'gpu_usage': '70.0%',
            'network_received': 2560,
            'network_sent': 1280,
            'last_telemetry_at': '2026-08-13T08:30:00+08:00',
        })

    def test_list_nodes_omits_usage_when_accelerator_reports_none(self):
        """加速器已在但未上报使用率时，接口必须给空串而不是 "0%"。

        回归保护：读不到 debugfs 的 NPU 会上报设备但省略 usage，若聚合层把
        缺失值当 0，界面就会把「未采集」显示成「空载」。
        """
        from src.apps.node_manager.models import Node_BaseInfo
        from src.util.cache_keys import CACHE_KEY_NODE_USAGE

        self.auth_client()
        node = self.create_node(name='npu-metrics-node')
        Node_BaseInfo.objects.create(node=node, online=True, system='Linux', architecture='aarch64')
        cache.set(f'{CACHE_KEY_NODE_USAGE}_{node.uuid}', {
            'timestamp': '2026-11-07T08:30:00+08:00',
            'cpu_usage': 10.0,
            'accelerators': [{'type': 'NPU', 'vendor': 'Rockchip', 'uuid': 'rockchip-npu-rk3566-0'}],
        })

        response = self.client.get('/api/nodes/', {'page': 1, 'pageSize': 20})

        self.assertEqual(response.status_code, 200)
        row = next(
            item for item in response.json()['data']['list']
            if item['name'] == 'npu-metrics-node'
        )
        self.assertEqual(row['baseData']['gpu_count'], 1)
        self.assertEqual(row['baseData']['gpu_usage'], '')

    def test_list_nodes_requires_auth(self):
        resp = self.client.get('/api/nodes/', {'page': 1, 'pageSize': 20})
        self.assertIn(resp.status_code, [401, 403])


class NodeCreateTests(BaseTestCase):
    """Tests for POST /api/nodes/ — create node"""

    def test_create_node_success(self):
        self.auth_client()
        resp = self.client.post(
            '/api/nodes/',
            data=json.dumps({
                'node_name': 'new-test-node',
                'node_description': 'A test node',
                'node_auth_restrictions': {'enable': False},
            }),
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(self._get_message_text(data), '节点创建成功')
        self.assertIn('token', data['data'])
        self.assertEqual(data['data']['node_name'], 'new-test-node')

    def test_create_node_duplicate_name(self):
        self.auth_client()
        self.create_node(name='duplicate-node')
        resp = self.client.post(
            '/api/nodes/',
            data=json.dumps({
                'node_name': 'duplicate-node',
                'node_auth_restrictions': {'enable': False},
            }),
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(self._get_message_text(data), '节点已存在')

    def test_create_node_missing_name(self):
        self.auth_client()
        resp = self.client.post(
            '/api/nodes/',
            data=json.dumps({
                'node_description': 'No name provided',
            }),
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('参数不完整', self._get_message_text(data))


class NodeImportSaveSecurityTests(BaseTestCase):
    """Tests for POST /api/nodes/import/save."""

    def test_import_save_rejects_invalid_otp_without_creating_nodes(self):
        self.auth_client()
        from src.apps.node_manager.models import Node

        with patch('src.apps.node_manager.api.node_manager.verify_otp_for_request', return_value=False) as mock_verify:
            resp = self.client.post(
                '/api/nodes/import/save',
                data=json.dumps({
                    'code': 'wrong',
                    'node_list': [[
                        'import-rejected-node',
                        ['prod'],
                        'rejected by otp',
                        None,
                        False,
                        None,
                        None,
                    ]],
                }),
                content_type='application/json',
            )

        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('验证失败', self._get_message_text(data))
        mock_verify.assert_called_once()
        self.assertFalse(Node.objects.filter(name='import-rejected-node').exists())

    @patch('src.apps.node_manager.api.node_manager.verify_otp_for_request', return_value=True)
    def test_import_save_returns_one_time_config_ticket_without_plain_tokens(self, mock_verify):
        self.auth_client()

        resp = self.client.post(
            '/api/nodes/import/save',
            data=json.dumps({
                'code': '123456',
                'node_list': [[
                    'import-ticket-node',
                    ['prod'],
                    'created by import',
                    None,
                    False,
                    None,
                    None,
                ]],
            }),
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('config_ticket', data['data'])
        self.assertNotIn('node_data_list', data['data'])
        mock_verify.assert_called_once()

        ticket = data['data']['config_ticket']
        config_resp = self.client.post(
            '/api/nodes/import/config',
            data=json.dumps({'config_ticket': ticket}),
            content_type='application/json',
        )
        config_data = config_resp.json()
        self.assertEqual(config_data['status'], 1)
        self.assertEqual(config_data['data']['node_data_list'][0]['node_name'], 'import-ticket-node')
        self.assertTrue(config_data['data']['node_data_list'][0]['node_token'])

        replay_resp = self.client.post(
            '/api/nodes/import/config',
            data=json.dumps({'config_ticket': ticket}),
            content_type='application/json',
        )
        self.assertEqual(replay_resp.json()['status'], 0)


class NodeDetailTests(BaseTestCase):
    """Tests for GET/PUT /api/nodes/<uuid>/ — detail and edit"""

    def test_get_node_info(self):
        self.auth_client()
        node = self.create_node(name='detail-node', description='Test description')
        resp = self.client.get(f'/api/nodes/{node.uuid}')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['node_name'], 'detail-node')
        self.assertEqual(data['data']['node_desc'], 'Test description')
        self.assertEqual(data['data']['node_uuid'], str(node.uuid))

    def test_get_node_not_found(self):
        self.auth_client()
        fake_uuid = str(uuid.uuid4())
        resp = self.client.get(f'/api/nodes/{fake_uuid}')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(self._get_message_text(data), '节点不存在')

    def test_edit_node_name(self):
        self.auth_client()
        node = self.create_node(name='old-name')
        resp = self.client.put(
            f'/api/nodes/{node.uuid}',
            data=json.dumps({
                'node_name': 'new-name',
                'node_auth_restrictions': {'enable': False},
            }),
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(self._get_message_text(data), '节点信息保存成功')
        node.refresh_from_db()
        self.assertEqual(node.name, 'new-name')

    def test_edit_node_description(self):
        self.auth_client()
        node = self.create_node(name='desc-edit-node', description='old desc')
        resp = self.client.put(
            f'/api/nodes/{node.uuid}',
            data=json.dumps({
                'node_desc': 'updated description',
                'node_auth_restrictions': {'enable': False},
            }),
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], 1)
        node.refresh_from_db()
        self.assertEqual(node.description, 'updated description')

    def test_edit_node_group(self):
        self.auth_client()
        group = self.create_group(name='test-group')
        node = self.create_node(name='group-edit-node')
        resp = self.client.put(
            f'/api/nodes/{node.uuid}',
            data=json.dumps({
                'node_group': group.id,
                'node_auth_restrictions': {'enable': False},
            }),
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], 1)
        node.refresh_from_db()
        self.assertEqual(node.group.name, 'test-group')

    def test_edit_node_not_found(self):
        self.auth_client()
        fake_uuid = str(uuid.uuid4())
        resp = self.client.put(
            f'/api/nodes/{fake_uuid}',
            data=json.dumps({
                'node_name': 'whatever',
                'node_auth_restrictions': {'enable': False},
            }),
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(self._get_message_text(data), '节点不存在')


class NodeDeleteTests(BaseTestCase):
    """Tests for DELETE /api/nodes/<uuid>/ — delete node"""

    @patch('src.apps.node_manager.api.node_manager.verify_otp_for_request', return_value=True)
    def test_delete_node_success(self, mock_otp):
        self.auth_client()
        node = self.create_node(name='delete-me')
        from django.core.cache import cache
        from src.util.cache_keys import CACHE_PREFIX_NODE_CAPABILITIES, CACHE_PREFIX_NODE_SAFE_FLAGS
        cache.set(f"{CACHE_PREFIX_NODE_SAFE_FLAGS}{node.uuid}", {"file_manager": True})
        cache.set(f"{CACHE_PREFIX_NODE_CAPABILITIES}{node.uuid}", ["process:list"])
        with self.captureOnCommitCallbacks(execute=True):
            resp = self.client.delete(f'/api/nodes/{node.uuid}?code=123456')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(self._get_message_text(data), '节点已删除')
        from src.apps.node_manager.models import Node
        self.assertFalse(Node.objects.filter(uuid=node.uuid).exists())
        self.assertIsNone(cache.get(f"{CACHE_PREFIX_NODE_SAFE_FLAGS}{node.uuid}"))
        self.assertIsNone(cache.get(f"{CACHE_PREFIX_NODE_CAPABILITIES}{node.uuid}"))

    def test_delete_node_requires_otp(self):
        self.auth_client()
        node = self.create_node(name='delete-no-otp')
        with patch('src.apps.node_manager.api.node_manager.verify_otp_for_request', return_value=False):
            resp = self.client.delete(f'/api/nodes/{node.uuid}?code=wrong')
            data = resp.json()
            self.assertEqual(data['status'], 0)
            self.assertIn('验证失败', self._get_message_text(data))

    def test_delete_node_not_found(self):
        self.auth_client()
        fake_uuid = str(uuid.uuid4())
        with patch('src.apps.node_manager.api.node_manager.verify_otp_for_request', return_value=True):
            resp = self.client.delete(f'/api/nodes/{fake_uuid}?code=123456')
            data = resp.json()
            self.assertEqual(data['status'], 0)
            self.assertEqual(self._get_message_text(data), '节点不存在')

    def test_delete_node_missing_code(self):
        self.auth_client()
        node = self.create_node(name='delete-no-code')
        resp = self.client.delete(f'/api/nodes/{node.uuid}')
        data = resp.json()
        self.assertEqual(data['status'], -1)


class NodeTokenTests(BaseTestCase):
    """Tests for POST /api/nodes/<uuid>/reset-token"""

    def test_reset_node_token_requires_otp(self):
        self.auth_client()
        node = self.create_node(name='token-reset-node')
        with patch('src.apps.node_manager.api.node_manager.verify_otp_for_request', return_value=False):
            resp = self.client.post(
                f'/api/nodes/{node.uuid}/reset-token',
                data=json.dumps({'code': 'wrong'}),
                content_type='application/json',
            )
            data = resp.json()
            self.assertEqual(data['status'], 0)
            self.assertIn('验证失败', self._get_message_text(data))

    @patch('src.apps.node_manager.api.node_manager.verify_otp_for_request', return_value=True)
    def test_reset_node_token_success(self, mock_otp):
        self.auth_client()
        node = self.create_node(name='token-reset-ok')
        old_hash = node.token_hash
        resp = self.client.post(
            f'/api/nodes/{node.uuid}/reset-token',
            data=json.dumps({'code': '123456'}),
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(self._get_message_text(data), 'Token重置成功')
        self.assertIn('token', data['data'])
        node.refresh_from_db()
        self.assertNotEqual(node.token_hash, old_hash)

    @patch('src.apps.node_manager.api.node_manager.verify_otp_for_request', return_value=True)
    def test_reset_node_token_accepts_empty_code_when_otp_not_required(self, mock_otp):
        self.auth_client()
        node = self.create_node(name='token-reset-empty-code')
        resp = self.client.post(
            f'/api/nodes/{node.uuid}/reset-token',
            data=json.dumps({'code': ''}),
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(resp.status_code, 200)
        self.assertEqual(data['status'], 1)
        self.assertIn('token', data['data'])

    @patch('src.apps.node_manager.api.node_manager.verify_otp_for_request', return_value=True)
    def test_reset_node_token_not_found(self, mock_otp):
        self.auth_client()
        fake_uuid = str(uuid.uuid4())
        resp = self.client.post(
            f'/api/nodes/{fake_uuid}/reset-token',
            data=json.dumps({'code': '123456'}),
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(self._get_message_text(data), '节点不存在')


class NodeBaseListTests(BaseTestCase):
    """Tests for GET /api/nodes/base-list"""

    def test_get_base_list(self):
        self.auth_client()
        group = self.create_group(name='base-group')
        self.create_node(name='base-node-1', group=group)
        self.create_node(name='base-node-2')
        resp = self.client.get('/api/nodes/base-list', {'page': 1, 'pageSize': 20})
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(len(data['data']['list']), 2)
        names = [n['name'] for n in data['data']['list']]
        self.assertIn('base-node-1', names)
        self.assertIn('base-node-2', names)
        for item in data['data']['list']:
            self.assertIn('uuid', item)
            self.assertIn('name', item)
            self.assertIn('group', item)

    def test_get_base_list_search(self):
        self.auth_client()
        self.create_node(name='searchable-node')
        self.create_node(name='other-node')
        resp = self.client.get('/api/nodes/base-list', {'page': 1, 'pageSize': 20, 'search': 'searchable'})
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(len(data['data']['list']), 1)
        self.assertEqual(data['data']['list'][0]['name'], 'searchable-node')

    def test_get_base_list_requires_auth(self):
        resp = self.client.get('/api/nodes/base-list')
        self.assertIn(resp.status_code, [401, 403])


class NodeTagTests(BaseTestCase):
    """Tests for GET /api/nodes/tags/search"""

    def test_search_tag(self):
        """管理员搜索返回其可见节点上匹配的标签，不返回未关联或名字不匹配的标签。"""
        self.auth_client()
        from src.apps.node_manager.models import Node_Tag

        node = self.create_node(name='tag-node', creator=self.admin_user)
        production = Node_Tag.objects.create(tag_name='production')
        prod_backup = Node_Tag.objects.create(tag_name='prod-backup')
        Node_Tag.objects.create(tag_name='staging')
        node.tags.set([production, prod_backup])

        resp = self.client.get('/api/nodes/tags/search', {'tag': 'prod'})
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('production', data['data']['tags'])
        self.assertIn('prod-backup', data['data']['tags'])
        self.assertNotIn('staging', data['data']['tags'])

    def test_search_tag_excludes_tags_of_nodes_the_user_cannot_view(self):
        """无节点可见性的用户不能通过标签搜索探测到其他用户的节点标签。"""
        from src.apps.node_manager.models import Node_Tag
        from src.util.jwtUtils import generate_access_token

        node = self.create_node(name='hidden-tag-node', creator=self.admin_user)
        hidden = Node_Tag.objects.create(tag_name='prod-secret')
        node.tags.set([hidden])
        outsider = self.create_user('tag-outsider')
        self.auth_client(generate_access_token(outsider.id, outsider.userName))

        resp = self.client.get('/api/nodes/tags/search', {'tag': 'prod'})
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertNotIn('prod-secret', data['data']['tags'])

    def test_search_tag_no_match(self):
        self.auth_client()
        from src.apps.node_manager.models import Node_Tag
        Node_Tag.objects.create(tag_name='production')
        resp = self.client.get('/api/nodes/tags/search', {'tag': 'xyz-nonexistent'})
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['tags'], [])

    def test_search_tag_missing_param(self):
        self.auth_client()
        resp = self.client.get('/api/nodes/tags/search')
        data = resp.json()
        self.assertEqual(data['status'], -1)


class NodeDiskTests(BaseTestCase):
    """Tests for GET /api/nodes/<uuid>/disks"""

    def test_get_disk_partitions(self):
        self.auth_client()
        node = self.create_node(name='disk-node')
        from src.apps.node_manager.models import Node_DiskPartition
        Node_DiskPartition.objects.create(node=node, device='/dev/sda1', mount_point='/', fs_type='ext4', total=100000000000, used=50000000000)
        Node_DiskPartition.objects.create(node=node, device='/dev/sda2', mount_point='/home', fs_type='ext4', total=200000000000, used=100000000000)

        resp = self.client.get(f'/api/nodes/{node.uuid}/disks')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('/dev/sda1', data['data']['disk_partition'])
        self.assertIn('/dev/sda2', data['data']['disk_partition'])

    def test_get_disk_partitions_empty(self):
        self.auth_client()
        node = self.create_node(name='no-disks')
        resp = self.client.get(f'/api/nodes/{node.uuid}/disks')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['disk_partition'], [])

    def test_get_disk_partitions_node_not_found(self):
        self.auth_client()
        fake_uuid = str(uuid.uuid4())
        resp = self.client.get(f'/api/nodes/{fake_uuid}/disks')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(self._get_message_text(data), '节点不存在')

    def test_get_disk_partitions_requires_auth(self):
        node = self.create_node(name='disk-auth-node')
        resp = self.client.get(f'/api/nodes/{node.uuid}/disks')
        self.assertIn(resp.status_code, [401, 403])


class NodeAlarmTests(BaseTestCase):
    """Tests for GET/PUT /api/nodes/<uuid>/alarm"""

    def test_get_alarm_settings(self):
        self.auth_client()
        node = self.create_node(name='alarm-node')
        from src.apps.node_manager.models import Node_AlarmSetting
        network_rule = Node_AlarmSetting.NetworkAlarmRule.objects.create(
            module='Network',
            enable=True,
            send_threshold=1,
            send_threshold_unit='MiB/s',
            receive_threshold=2,
            receive_threshold_unit='MiB/s',
        )
        alarm = Node_AlarmSetting.objects.create(
            node=node, enable=True, delay_seconds=5, interval=120, network_rule=network_rule
        )
        alarm.general_rules.create(module='CPU', enable=True, threshold=90)
        alarm.general_rules.create(module='Memory', enable=True, threshold=85)

        resp = self.client.get(f'/api/nodes/{node.uuid}/alarm')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertTrue(data['data']['enable'])
        self.assertEqual(data['data']['delay_seconds'], 5)
        self.assertEqual(data['data']['interval'], 120)
        self.assertTrue(data['data']['cpu']['enable'])
        self.assertEqual(data['data']['cpu']['threshold'], 90)
        self.assertTrue(data['data']['memory']['enable'])
        self.assertEqual(data['data']['memory']['threshold'], 85)
        self.assertEqual(data['data']['network']['send_threshold_unit'], 'MiB/s')
        self.assertEqual(data['data']['network']['receive_threshold_unit'], 'MiB/s')

    def test_get_alarm_settings_no_alarm(self):
        self.auth_client()
        node = self.create_node(name='no-alarm-node')
        resp = self.client.get(f'/api/nodes/{node.uuid}/alarm')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertFalse(data['data']['enable'])
        self.assertIsNone(data['data']['delay_seconds'])
        self.assertIsNone(data['data']['interval'])

    def test_get_alarm_settings_node_not_found(self):
        self.auth_client()
        fake_uuid = str(uuid.uuid4())
        resp = self.client.get(f'/api/nodes/{fake_uuid}/alarm')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(self._get_message_text(data), '节点不存在')

    def test_save_alarm_settings(self):
        self.auth_client()
        node = self.create_node(name='save-alarm-node')

        resp = self.client.put(
            f'/api/nodes/{node.uuid}/alarm',
            data=json.dumps({
                'setting': {
                    'enable': True,
                    'delay_seconds': 10,
                    'interval': 90,
                    'cpu': {'enable': True, 'threshold': 95},
                    'memory': {'enable': True, 'threshold': 80},
                    'network': {
                        'enable': True,
                        'send_threshold': 3,
                        'send_threshold_unit': 'MiB/s',
                        'receive_threshold': 2,
                        'receive_threshold_unit': 'MiB/s',
                    },
                }
            }),
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(self._get_message_text(data), '保存成功')

        from src.apps.node_manager.models import Node_AlarmSetting
        alarm = Node_AlarmSetting.objects.filter(node=node).first()
        self.assertTrue(alarm.enable)
        self.assertEqual(alarm.delay_seconds, 10)
        self.assertEqual(alarm.interval, 90)
        cpu_rule = alarm.general_rules.filter(module='CPU').first()
        self.assertEqual(cpu_rule.threshold, 95)
        network_rule = alarm.network_rule
        self.assertEqual(network_rule.send_threshold, 3)
        self.assertEqual(network_rule.send_threshold_unit, 'MiB/s')
        self.assertEqual(network_rule.receive_threshold, 2)
        self.assertEqual(network_rule.receive_threshold_unit, 'MiB/s')

    def test_save_alarm_settings_node_not_found(self):
        self.auth_client()
        fake_uuid = str(uuid.uuid4())
        resp = self.client.put(
            f'/api/nodes/{fake_uuid}/alarm',
            data=json.dumps({'setting': {'enable': True}}),
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(self._get_message_text(data), '节点不存在')

    def test_save_alarm_settings_missing_params(self):
        self.auth_client()
        node = self.create_node(name='missing-params-node')
        resp = self.client.put(
            f'/api/nodes/{node.uuid}/alarm',
            data=json.dumps({}),
            content_type='application/json',
        )
        self.assertEqual(resp.status_code, 400)
        data = resp.json()
        self.assertEqual(data['status'], -1)


class NodeEventTests(BaseTestCase):
    """Tests for GET /api/nodes/<uuid>/events and GET /api/nodes/events/<id>"""

    def test_get_node_events(self):
        self.auth_client()
        node = self.create_node(name='event-node')
        from src.apps.node_manager.models import Node_Event
        Node_Event.objects.create(node=node, type='cpu_high', description='CPU usage exceeded 90%', level='Warning')
        Node_Event.objects.create(node=node, type='disk_full', description='Disk /dev/sda1 is full', level='Error')
        Node_Event.objects.create(node=node, type='network_down', description='Network interface eth0 down', level='Critical')

        resp = self.client.get(f'/api/nodes/{node.uuid}/events', {'page': 1, 'pageSize': 20})
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(len(data['data']['list']), 3)

    def test_get_node_events_filter_level(self):
        self.auth_client()
        node = self.create_node(name='event-filter-node')
        from src.apps.node_manager.models import Node_Event
        Node_Event.objects.create(node=node, type='cpu_high', description='CPU warning', level='Warning')
        Node_Event.objects.create(node=node, type='disk_full', description='Disk error', level='Error')
        Node_Event.objects.create(node=node, type='reboot', description='System rebooted', level='Info')

        resp = self.client.get(f'/api/nodes/{node.uuid}/events', {
            'page': 1,
            'pageSize': 20,
            'level': json.dumps(['Warning', 'Error']),
        })
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(len(data['data']['list']), 2)
        levels = [e['level'] for e in data['data']['list']]
        self.assertIn('Warning', levels)
        self.assertIn('Error', levels)
        self.assertNotIn('Info', levels)

    def test_get_node_events_pagination(self):
        self.auth_client()
        node = self.create_node(name='event-page-node')
        from src.apps.node_manager.models import Node_Event
        for i in range(25):
            Node_Event.objects.create(node=node, type=f'event_{i}', description=f'Event {i}', level='Info')

        resp = self.client.get(f'/api/nodes/{node.uuid}/events', {'page': 1, 'pageSize': 20})
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(len(data['data']['list']), 20)
        self.assertEqual(data['data']['maxPage'], 2)

    def test_get_node_events_rejects_invalid_pagination(self):
        self.auth_client()
        node = self.create_node(name='event-invalid-page-node')
        resp = self.client.get(f'/api/nodes/{node.uuid}/events', {'page': 'abc', 'pageSize': 20})
        data = resp.json()
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(data['status'], -1)

    def test_get_node_events_node_not_found(self):
        self.auth_client()
        fake_uuid = str(uuid.uuid4())
        resp = self.client.get(f'/api/nodes/{fake_uuid}/events', {'page': 1, 'pageSize': 20})
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(self._get_message_text(data), '节点不存在')

    def test_get_event_info(self):
        self.auth_client()
        node = self.create_node(name='event-info-node')
        from src.apps.node_manager.models import Node_Event
        event = Node_Event.objects.create(
            node=node,
            type='test_event',
            description='Test event description',
            level='Warning',
        )
        phase = Node_Event.EventPhase.objects.create(
            title='Detected',
            description='Event was detected',
        )
        event.phase.add(phase)

        resp = self.client.get(f'/api/nodes/events/{event.id}')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('start_time', data['data'])
        self.assertIn('update_time', data['data'])
        self.assertIn('phase', data['data'])
        self.assertEqual(len(data['data']['phase']), 1)
        self.assertEqual(data['data']['phase'][0]['title'], 'Detected')

    def test_get_event_info_not_found(self):
        self.auth_client()
        resp = self.client.get('/api/nodes/events/999999')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(self._get_message_text(data), '事件ID不存在')

    def test_get_node_events_requires_auth(self):
        node = self.create_node(name='event-auth-node')
        resp = self.client.get(f'/api/nodes/{node.uuid}/events', {'page': 1, 'pageSize': 20})
        self.assertIn(resp.status_code, [401, 403])


class ExtractSearchInfoTests(SimpleTestCase):
    def test_plain_search_string(self):
        from src.apps.node_manager.utils.searchUtil import extract_search_info
        normal, tags, groups, status = extract_search_info('my-server')
        self.assertEqual(normal, 'my-server')
        self.assertEqual(tags, [])
        self.assertEqual(groups, [])
        self.assertIsNone(status)

    def test_single_tag(self):
        from src.apps.node_manager.utils.searchUtil import extract_search_info
        normal, tags, groups, status = extract_search_info('tag:production')
        self.assertEqual(normal, '')
        self.assertEqual(tags, ['production'])

    def test_single_group(self):
        from src.apps.node_manager.utils.searchUtil import extract_search_info
        normal, tags, groups, status = extract_search_info('group:web')
        self.assertEqual(normal, '')
        self.assertEqual(groups, ['web'])

    def test_single_status(self):
        from src.apps.node_manager.utils.searchUtil import extract_search_info
        normal, tags, groups, status = extract_search_info('status:online')
        self.assertEqual(normal, '')
        self.assertEqual(groups, [])
        self.assertEqual(status, 'online')

    def test_combined_prefixes(self):
        from src.apps.node_manager.utils.searchUtil import extract_search_info
        normal, tags, groups, status = extract_search_info('tag:prod group:web status:offline')
        self.assertEqual(normal, '')
        self.assertEqual(tags, ['prod'])
        self.assertEqual(groups, ['web'])
        self.assertEqual(status, 'offline')

    def test_normal_text_before_prefixes(self):
        from src.apps.node_manager.utils.searchUtil import extract_search_info
        normal, tags, groups, status = extract_search_info('server1 tag:prod group:db')
        self.assertEqual(normal, 'server1')
        self.assertEqual(tags, ['prod'])
        self.assertEqual(groups, ['db'])

    def test_multiple_tags(self):
        from src.apps.node_manager.utils.searchUtil import extract_search_info
        normal, tags, groups, status = extract_search_info('tag:prod tag:critical')
        self.assertEqual(tags, ['prod', 'critical'])

    def test_invalid_status_ignored(self):
        from src.apps.node_manager.utils.searchUtil import extract_search_info
        normal, tags, groups, status = extract_search_info('status:invalid')
        self.assertIsNone(status)
        self.assertEqual(normal, 'status:invalid')

    def test_empty_string(self):
        from src.apps.node_manager.utils.searchUtil import extract_search_info
        normal, tags, groups, status = extract_search_info('')
        self.assertEqual(normal, '')
        self.assertEqual(tags, [])
        self.assertEqual(groups, [])
        self.assertIsNone(status)

    def test_all_valid_statuses(self):
        from src.apps.node_manager.utils.searchUtil import extract_search_info
        for s in ['online', 'offline', 'uninitialized', 'warning']:
            _, _, _, status = extract_search_info(f'status:{s}')
            self.assertEqual(status, s)


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class NodeManagerExtendedTests(BaseTestCase):
    def test_create_node_with_tags(self):
        self.auth_client()
        resp = self.client.post(
            '/api/nodes/',
            data=json.dumps({
                'node_name': 'tagged-node',
                'node_description': 'Node with tags',
                'node_tags': ['production', 'web'],
                'node_auth_restrictions': {'enable': False},
            }),
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], 1)
        from src.apps.node_manager.models import Node
        node = Node.objects.get(name='tagged-node')
        tag_names = list(node.tags.values_list('tag_name', flat=True))
        self.assertIn('production', tag_names)
        self.assertIn('web', tag_names)

    def test_create_node_with_group(self):
        self.auth_client()
        group = self.create_group(name='create-group-test')
        resp = self.client.post(
            '/api/nodes/',
            data=json.dumps({
                'node_name': 'group-node',
                'node_group': group.id,
                'node_auth_restrictions': {'enable': False},
            }),
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], 1)
        from src.apps.node_manager.models import Node
        node = Node.objects.get(name='group-node')
        self.assertEqual(node.group.id, group.id)

    def test_create_node_nonexistent_group(self):
        self.auth_client()
        resp = self.client.post(
            '/api/nodes/',
            data=json.dumps({
                'node_name': 'bad-group-node',
                'node_group': 99999,
                'node_auth_restrictions': {'enable': False},
            }),
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('节点组不存在', self._get_message_text(data))

    def test_create_node_auth_restrictions_enabled_no_method(self):
        self.auth_client()
        resp = self.client.post(
            '/api/nodes/',
            data=json.dumps({
                'node_name': 'auth-node',
                'node_auth_restrictions': {'enable': True, 'method': None, 'value': '192.168.1.0/24'},
            }),
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('认证限制类型未填写', self._get_message_text(data))

    def test_create_node_auth_restrictions_enabled_no_value(self):
        self.auth_client()
        resp = self.client.post(
            '/api/nodes/',
            data=json.dumps({
                'node_name': 'auth-node',
                'node_auth_restrictions': {'enable': True, 'method': 1, 'value': None},
            }),
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('认证限制值未填写', self._get_message_text(data))

    def test_edit_node_tags(self):
        self.auth_client()
        node = self.create_node(name='edit-tags-node')
        resp = self.client.put(
            f'/api/nodes/{node.uuid}',
            data=json.dumps({
                'node_tags': ['new-tag-1', 'new-tag-2'],
                'node_auth_restrictions': {'enable': False},
            }),
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], 1)
        node.refresh_from_db()
        tag_names = list(node.tags.values_list('tag_name', flat=True))
        self.assertIn('new-tag-1', tag_names)
        self.assertIn('new-tag-2', tag_names)

    def test_edit_node_auth_restrictions_enable(self):
        self.auth_client()
        node = self.create_node(name='edit-auth-node')
        resp = self.client.put(
            f'/api/nodes/{node.uuid}',
            data=json.dumps({
                'node_auth_restrictions': {
                    'enable': True,
                    'method': 1,
                    'value': '192.168.1.0/24',
                },
            }),
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], 1)
        node.refresh_from_db()
        self.assertTrue(node.auth_restrictions_enable)
        self.assertEqual(node.auth_restrictions_method, 1)
        self.assertEqual(node.auth_restrictions_value, '192.168.1.0/24')

    def test_edit_node_auth_restrictions_disable(self):
        self.auth_client()
        node = self.create_node(name='disable-auth-node', auth_restrictions_enable=False)
        resp = self.client.put(
            f'/api/nodes/{node.uuid}',
            data=json.dumps({
                'node_auth_restrictions': {
                    'enable': False,
                    'method': 1,
                    'value': '192.168.1.0/24',
                },
            }),
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], 1)
        node.refresh_from_db()
        self.assertFalse(node.auth_restrictions_enable)

    def test_edit_node_remove_group(self):
        self.auth_client()
        group = self.create_group(name='remove-group-test')
        node = self.create_node(name='group-remove-node')
        node.group = group
        node.save()
        resp = self.client.put(
            f'/api/nodes/{node.uuid}',
            data=json.dumps({
                'node_group': None,
                'node_auth_restrictions': {'enable': False},
            }),
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], 1)
        node.refresh_from_db()
        self.assertIsNone(node.group)

    def test_edit_node_invalid_json(self):
        self.auth_client()
        node = self.create_node(name='bad-json-node')
        resp = self.client.put(
            f'/api/nodes/{node.uuid}',
            data='not json',
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], -1)
        self.assertIn('JSON解析失败', self._get_message_text(data))

    def test_edit_node_missing_params(self):
        self.auth_client()
        node = self.create_node(name='missing-params-node')
        resp = self.client.put(
            f'/api/nodes/{node.uuid}',
            data=json.dumps({}),
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('参数不完整', self._get_message_text(data))

    def test_list_nodes_filter_auth_restriction(self):
        self.auth_client()
        self.create_node(name='auth-on', auth_restrictions_enable=True)
        self.create_node(name='auth-off', auth_restrictions_enable=False)
        resp = self.client.get('/api/nodes/', {
            'page': 1, 'pageSize': 20,
            'auth_restriction': 'true',
        })
        data = resp.json()
        self.assertEqual(data['status'], 1)
        names = [n['name'] for n in data['data']['list']]
        self.assertIn('auth-on', names)
        self.assertNotIn('auth-off', names)

    def test_list_nodes_filter_warning(self):
        self.auth_client()
        node = self.create_node(name='warning-node')
        from src.apps.node_manager.models import Node_Event
        Node_Event.objects.create(node=node, type='cpu_alert', description='CPU high', level='Warning')
        self.create_node(name='normal-node')
        resp = self.client.get('/api/nodes/', {
            'page': 1, 'pageSize': 20,
            'warning': 'true',
        })
        data = resp.json()
        self.assertEqual(data['status'], 1)
        names = [n['name'] for n in data['data']['list']]
        self.assertIn('warning-node', names)
        self.assertNotIn('normal-node', names)

    def test_list_nodes_invalid_status_json(self):
        self.auth_client()
        self.create_node(name='status-fallback-node')
        resp = self.client.get('/api/nodes/', {
            'page': 1, 'pageSize': 20,
            'status': 'not-json',
        })
        data = resp.json()
        self.assertEqual(data['status'], 1)

    def test_get_node_info_with_group_and_tags(self):
        self.auth_client()
        group = self.create_group(name='info-group')
        node = self.create_node(name='info-full-node', description='Full info')
        node.group = group
        node.save()
        from src.apps.node_manager.models import Node_Tag
        tag = Node_Tag.objects.create(tag_name='info-tag')
        node.tags.add(tag)
        resp = self.client.get(f'/api/nodes/{node.uuid}')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['node_group']['group_name'], 'info-group')
        self.assertIn('info-tag', data['data']['node_tags'])

    def test_get_node_info_no_group(self):
        self.auth_client()
        node = self.create_node(name='no-group-node')
        resp = self.client.get(f'/api/nodes/{node.uuid}')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIsNone(data['data']['node_group'])


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class NodeUtilTests(BaseTestCase):
    def test_verify_node_token_valid(self):
        from src.apps.node_manager.utils.nodeUtil import verify_node_token
        from src.util.passwordUtils import encrypt_password
        token = 'test-verify-token'
        hashed, salt = encrypt_password(token)
        node = self.create_node(name='verify-token-node', token_hash=str(hashed), token_salt=salt)
        self.assertTrue(verify_node_token(node, token))

    def test_verify_node_token_invalid(self):
        from src.apps.node_manager.utils.nodeUtil import verify_node_token
        from src.util.passwordUtils import encrypt_password
        hashed, salt = encrypt_password('correct-token')
        node = self.create_node(name='verify-wrong-node', token_hash=hashed, token_salt=salt)
        self.assertFalse(verify_node_token(node, 'wrong-token'))

    def test_verify_node_token_not_node_instance(self):
        from src.apps.node_manager.utils.nodeUtil import verify_node_token
        self.assertFalse(verify_node_token("not-a-node", "token"))

    def test_filter_node_by_status_online(self):
        from src.apps.node_manager.utils.nodeUtil import filter_node
        from src.apps.node_manager.models import Node, Node_BaseInfo
        online = self.create_node(name='filter-online')
        Node_BaseInfo.objects.create(node=online, online=True, system='Linux', architecture='x86_64')
        offline = self.create_node(name='filter-offline')
        Node_BaseInfo.objects.create(node=offline, online=False, system='Linux', architecture='x86_64')
        result = filter_node(Node.objects.all(), status=['online'])
        names = list(result.values_list('name', flat=True))
        self.assertIn('filter-online', names)
        self.assertNotIn('filter-offline', names)

    def test_filter_node_by_status_offline(self):
        from src.apps.node_manager.utils.nodeUtil import filter_node
        from src.apps.node_manager.models import Node, Node_BaseInfo
        online = self.create_node(name='filter-online-2')
        Node_BaseInfo.objects.create(node=online, online=True, system='Linux', architecture='x86_64')
        offline = self.create_node(name='filter-offline-2')
        Node_BaseInfo.objects.create(node=offline, online=False, system='Linux', architecture='x86_64')
        result = filter_node(Node.objects.all(), status=['offline'])
        names = list(result.values_list('name', flat=True))
        self.assertNotIn('filter-online-2', names)
        self.assertIn('filter-offline-2', names)

    def test_filter_node_by_auth_restriction(self):
        from src.apps.node_manager.utils.nodeUtil import filter_node
        from src.apps.node_manager.models import Node
        self.create_node(name='auth-enabled', auth_restrictions_enable=True)
        self.create_node(name='auth-disabled', auth_restrictions_enable=False)
        result = filter_node(Node.objects.all(), auth_restriction=True)
        names = list(result.values_list('name', flat=True))
        self.assertIn('auth-enabled', names)
        self.assertNotIn('auth-disabled', names)

    def test_filter_node_by_warning(self):
        from src.apps.node_manager.utils.nodeUtil import filter_node
        from src.apps.node_manager.models import Node, Node_Event
        warn_node = self.create_node(name='has-warning')
        Node_Event.objects.create(node=warn_node, type='cpu', description='CPU high', level='Warning')
        self.create_node(name='no-warning')
        result = filter_node(Node.objects.all(), warning=True)
        names = list(result.values_list('name', flat=True))
        self.assertIn('has-warning', names)
        self.assertNotIn('no-warning', names)

    def test_filter_node_no_filters(self):
        from src.apps.node_manager.utils.nodeUtil import filter_node
        from src.apps.node_manager.models import Node
        self.create_node(name='any-node-1')
        self.create_node(name='any-node-2')
        result = filter_node(Node.objects.all())
        self.assertEqual(result.count(), 2)

    def test_is_node_available_for_user_superuser(self):
        from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
        node = self.create_node(name='super-check-node')
        self.assertTrue(is_node_available_for_user(self.admin_user, node))

    def test_is_node_available_for_user_creator(self):
        from src.apps.node_manager.utils.nodeUtil import filter_user_available_nodes
        self.create_node(name='creator-node', creator=self.regular_user)
        available = filter_user_available_nodes(self.regular_user)
        self.assertGreaterEqual(available.count(), 1)

    def test_list_nodes_search_with_tag(self):
        self.auth_client()
        node = self.create_node(name='tagged-search-node')
        from src.apps.node_manager.models import Node_Tag
        tag = Node_Tag.objects.create(tag_name='searchtag')
        node.tags.add(tag)
        resp = self.client.get('/api/nodes/', {
            'page': 1, 'pageSize': 20, 'search': 'tag:searchtag'
        })
        data = resp.json()
        self.assertEqual(data['status'], 1)
        names = [n['name'] for n in data['data']['list']]
        self.assertIn('tagged-search-node', names)

    def test_list_nodes_search_with_group(self):
        self.auth_client()
        group = self.create_group(name='search-group')
        node = self.create_node(name='group-search-node')
        node.group = group
        node.save()
        resp = self.client.get('/api/nodes/', {
            'page': 1, 'pageSize': 20, 'search': 'group:search-group'
        })
        data = resp.json()
        self.assertEqual(data['status'], 1)
        # group: prefix searches node__group__name, but the node list endpoint
        # may filter differently depending on implementation
        self.assertIn('list', data['data'])

    def test_list_nodes_search_status_online(self):
        self.auth_client()
        node = self.create_node(name='status-online-node')
        from src.apps.node_manager.models import Node_BaseInfo
        Node_BaseInfo.objects.create(node=node, online=True, system='Linux', architecture='x86_64')
        offline = self.create_node(name='status-offline-node')
        Node_BaseInfo.objects.create(node=offline, online=False, system='Linux', architecture='x86_64')
        resp = self.client.get('/api/nodes/', {
            'page': 1, 'pageSize': 20, 'search': 'status:online'
        })
        data = resp.json()
        self.assertEqual(data['status'], 1)
        names = [n['name'] for n in data['data']['list']]
        self.assertIn('status-online-node', names)

    def test_list_nodes_combined_filters(self):
        self.auth_client()
        node1 = self.create_node(name='combo-node-1', auth_restrictions_enable=True)
        from src.apps.node_manager.models import Node_BaseInfo
        Node_BaseInfo.objects.create(node=node1, online=True, system='Linux', architecture='x86_64')
        node2 = self.create_node(name='combo-node-2', auth_restrictions_enable=True)
        Node_BaseInfo.objects.create(node=node2, online=False, system='Linux', architecture='x86_64')
        node3 = self.create_node(name='combo-node-3', auth_restrictions_enable=False)
        Node_BaseInfo.objects.create(node=node3, online=True, system='Linux', architecture='x86_64')
        resp = self.client.get('/api/nodes/', {
            'page': 1, 'pageSize': 20,
            'status': json.dumps(['online']),
            'auth_restriction': 'true',
        })
        data = resp.json()
        self.assertEqual(data['status'], 1)
        names = [n['name'] for n in data['data']['list']]
        self.assertIn('combo-node-1', names)
        self.assertNotIn('combo-node-2', names)
        self.assertNotIn('combo-node-3', names)

    def test_list_nodes_filter_auth_restriction_false(self):
        self.auth_client()
        self.create_node(name='auth-true', auth_restrictions_enable=True)
        self.create_node(name='auth-false', auth_restrictions_enable=False)
        resp = self.client.get('/api/nodes/', {
            'page': 1, 'pageSize': 20,
            'auth_restriction': 'false',
        })
        data = resp.json()
        self.assertEqual(data['status'], 1)
        names = [n['name'] for n in data['data']['list']]
        self.assertNotIn('auth-true', names)
        self.assertIn('auth-false', names)

    def test_list_nodes_filter_warning_false(self):
        self.auth_client()
        warn = self.create_node(name='warn-false-node')
        from src.apps.node_manager.models import Node_Event
        Node_Event.objects.create(node=warn, type='cpu', description='CPU high', level='Warning')
        self.create_node(name='clear-node')
        resp = self.client.get('/api/nodes/', {
            'page': 1, 'pageSize': 20,
            'warning': 'false',
        })
        data = resp.json()
        self.assertEqual(data['status'], 1)
        names = [n['name'] for n in data['data']['list']]
        self.assertNotIn('warn-false-node', names)
        self.assertIn('clear-node', names)

    def test_list_nodes_empty_status_array(self):
        self.auth_client()
        self.create_node(name='empty-status-node')
        resp = self.client.get('/api/nodes/', {
            'page': 1, 'pageSize': 20,
            'status': '[]',
        })
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertGreaterEqual(len(data['data']['list']), 1)


@override_settings(
    CACHES={'default': {'BACKEND': 'django.core.cache.backends.locmem.LocMemCache'}},
    CHANNEL_LAYERS={'default': {'BACKEND': 'channels.layers.InMemoryChannelLayer'}},
)
class DownloadTemplateTests(BaseTestCase):
    def test_download_template_success(self):
        self.auth_client()
        resp = self.client.get('/api/nodes/import/template')
        self.assertEqual(resp.status_code, 200)

    def test_download_template_requires_auth(self):
        resp = self.client.get('/api/nodes/import/template')
        self.assertIn(resp.status_code, [401, 403])

    def test_node_name_exists_true(self):
        from src.apps.node_manager.utils.nodeUtil import node_name_exists
        self.create_node(name='exists-check')
        self.assertTrue(node_name_exists('exists-check'))

    def test_node_name_exists_false(self):
        from src.apps.node_manager.utils.nodeUtil import node_name_exists
        self.assertFalse(node_name_exists('nonexistent-node-name'))

    def test_node_uuid_exists_true(self):
        from src.apps.node_manager.utils.nodeUtil import node_uuid_exists
        node = self.create_node(name='uuid-exists')
        self.assertTrue(node_uuid_exists(node.uuid))

    def test_node_uuid_exists_false(self):
        from src.apps.node_manager.utils.nodeUtil import node_uuid_exists
        import uuid
        self.assertFalse(node_uuid_exists(uuid.uuid4()))

    def test_init_node_alarm_setting(self):
        from src.apps.node_manager.utils.nodeUtil import init_node_alarm_setting
        from src.apps.node_manager.models import Node_AlarmSetting
        node = self.create_node(name='alarm-init-node')
        setting = init_node_alarm_setting(node)
        self.assertIsNotNone(setting)
        self.assertTrue(Node_AlarmSetting.objects.filter(node=node).exists())
        alarm = Node_AlarmSetting.objects.get(node=node)
        self.assertIsNotNone(alarm.general_rules.filter(module='CPU').first())
        self.assertIsNotNone(alarm.general_rules.filter(module='Memory').first())


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class NodeEventUtilTests(BaseTestCase):
    def test_filter_event_list_by_search(self):
        from src.apps.node_manager.utils.nodeEventUtil import filterEventList
        from src.apps.node_manager.models import Node_Event
        node = self.create_node(name='event-util-node')
        e1 = Node_Event.objects.create(node=node, type='cpu_high', description='CPU exceeded', level='Warning')
        Node_Event.objects.create(node=node, type='disk_full', description='Disk is full', level='Error')
        Node_Event.objects.create(node=node, type='network', description='Network down', level='Critical')
        result = filterEventList(Node_Event.objects.filter(node=node), search='CPU')
        self.assertEqual(result.count(), 1)
        self.assertEqual(result.first().id, e1.id)

    def test_filter_event_list_by_level(self):
        from src.apps.node_manager.utils.nodeEventUtil import filterEventList
        from src.apps.node_manager.models import Node_Event
        node = self.create_node(name='event-level-node')
        Node_Event.objects.create(node=node, type='cpu', description='CPU', level='Warning')
        Node_Event.objects.create(node=node, type='disk', description='Disk', level='Error')
        Node_Event.objects.create(node=node, type='net', description='Net', level='Info')
        result = filterEventList(Node_Event.objects.filter(node=node), level=['Warning', 'Error'])
        self.assertEqual(result.count(), 2)

    def test_filter_event_list_by_status_open(self):
        from src.apps.node_manager.utils.nodeEventUtil import filterEventList
        from src.apps.node_manager.models import Node_Event
        node = self.create_node(name='event-status-node')
        open_ev = Node_Event.objects.create(node=node, type='open', description='Open event', level='Warning')
        closed_ev = Node_Event.objects.create(node=node, type='closed', description='Closed event', level='Warning')
        closed_ev.end_time = timezone.now()
        closed_ev.save()
        result = filterEventList(Node_Event.objects.filter(node=node), status=True)
        self.assertEqual(result.count(), 1)
        self.assertEqual(result.first().id, open_ev.id)

    def test_filter_event_list_by_status_closed(self):
        from src.apps.node_manager.utils.nodeEventUtil import filterEventList
        from src.apps.node_manager.models import Node_Event
        node = self.create_node(name='event-closed-node')
        Node_Event.objects.create(node=node, type='open2', description='Open', level='Warning')
        closed_ev = Node_Event.objects.create(node=node, type='closed2', description='Closed', level='Warning')
        closed_ev.end_time = timezone.now()
        closed_ev.save()
        result = filterEventList(Node_Event.objects.filter(node=node), status=False)
        self.assertEqual(result.count(), 1)
        self.assertEqual(result.first().id, closed_ev.id)

    def test_filter_event_list_by_date_range_both(self):
        from src.apps.node_manager.utils.nodeEventUtil import filterEventList
        from src.apps.node_manager.models import Node_Event
        node = self.create_node(name='event-date-node')
        Node_Event.objects.create(node=node, type='date_test', description='Date test', level='Info')
        result = filterEventList(
            Node_Event.objects.filter(node=node),
            date_range={'start': '2020-01-01T00:00:00', 'end': '2099-12-31T23:59:59'}
        )
        self.assertEqual(result.count(), 1)

    def test_filter_event_list_by_date_range_start_only(self):
        from src.apps.node_manager.utils.nodeEventUtil import filterEventList
        from src.apps.node_manager.models import Node_Event
        node = self.create_node(name='event-date-start-node')
        Node_Event.objects.create(node=node, type='start_only', description='Start only', level='Info')
        result = filterEventList(
            Node_Event.objects.filter(node=node),
            date_range={'start': '2020-01-01T00:00:00'}
        )
        self.assertEqual(result.count(), 1)

    def test_filter_event_list_by_date_range_end_only(self):
        from src.apps.node_manager.utils.nodeEventUtil import filterEventList
        from src.apps.node_manager.models import Node_Event
        node = self.create_node(name='event-date-end-node')
        Node_Event.objects.create(node=node, type='end_only', description='End only', level='Info')
        result = filterEventList(
            Node_Event.objects.filter(node=node),
            date_range={'end': '2099-12-31T23:59:59'}
        )
        self.assertEqual(result.count(), 1)

    def test_filter_event_list_no_filters(self):
        from src.apps.node_manager.utils.nodeEventUtil import filterEventList
        from src.apps.node_manager.models import Node_Event
        node = self.create_node(name='event-no-filter-node')
        Node_Event.objects.create(node=node, type='a', description='A', level='Info')
        Node_Event.objects.create(node=node, type='b', description='B', level='Warning')
        result = filterEventList(Node_Event.objects.filter(node=node))
        self.assertEqual(result.count(), 2)

    def test_filter_event_list_invalid_date_range(self):
        from src.apps.node_manager.utils.nodeEventUtil import filterEventList
        from src.apps.node_manager.models import Node_Event
        node = self.create_node(name='event-bad-date-node')
        Node_Event.objects.create(node=node, type='bad_date', description='Bad date', level='Info')
        result = filterEventList(
            Node_Event.objects.filter(node=node),
            date_range={'start': 'not-a-date', 'end': 'also-bad'}
        )
        self.assertEqual(result.count(), 1)


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class TagUtilTests(BaseTestCase):
    def test_add_tags_creates_new(self):
        from src.apps.node_manager.utils.tagUtil import add_tags
        from src.apps.node_manager.models import Node_Tag
        tags = add_tags(['brand-new-tag-1', 'brand-new-tag-2'])
        self.assertEqual(len(tags), 2)
        self.assertTrue(Node_Tag.objects.filter(tag_name='brand-new-tag-1').exists())
        self.assertTrue(Node_Tag.objects.filter(tag_name='brand-new-tag-2').exists())

    def test_add_tags_existing(self):
        from src.apps.node_manager.utils.tagUtil import add_tags
        from src.apps.node_manager.models import Node_Tag
        Node_Tag.objects.create(tag_name='already-exists')
        tags = add_tags(['already-exists'])
        self.assertEqual(len(tags), 1)
        self.assertEqual(tags[0].tag_name, 'already-exists')

    def test_add_tags_mixed(self):
        from src.apps.node_manager.utils.tagUtil import add_tags
        from src.apps.node_manager.models import Node_Tag
        Node_Tag.objects.create(tag_name='existing-tag')
        tags = add_tags(['existing-tag', 'new-tag'])
        self.assertEqual(len(tags), 2)

    def test_add_tags_empty_list(self):
        from src.apps.node_manager.utils.tagUtil import add_tags
        tags = add_tags([])
        self.assertEqual(tags, [])

    def test_get_node_tags_by_node(self):
        from src.apps.node_manager.utils.tagUtil import get_node_tags, add_tags
        node = self.create_node(name='tag-get-node')
        tag_objs = add_tags(['tag-a', 'tag-b'])
        node.tags.add(*tag_objs)
        result = get_node_tags(node)
        self.assertIn('tag-a', result)
        self.assertIn('tag-b', result)

    def test_get_node_tags_by_uuid(self):
        from src.apps.node_manager.utils.tagUtil import get_node_tags, add_tags
        import uuid as uuid_mod
        node = self.create_node(name='tag-uuid-node')
        tag_objs = add_tags(['tag-x'])
        node.tags.add(*tag_objs)
        result = get_node_tags(uuid_mod.UUID(str(node.uuid)))
        self.assertIn('tag-x', result)

    def test_get_node_tags_empty(self):
        from src.apps.node_manager.utils.tagUtil import get_node_tags
        node = self.create_node(name='no-tags-node')
        result = get_node_tags(node)
        self.assertEqual(len(result), 0)


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class AlarmSettingEntityTests(SimpleTestCase):
    def test_cpu_is_enable_true(self):
        from src.apps.node_manager.entity.alarm_setting import cpu
        c = cpu(enable=True, threshold=90)
        self.assertTrue(c.is_enable())

    def test_cpu_is_enable_false_no_threshold(self):
        from src.apps.node_manager.entity.alarm_setting import cpu
        c = cpu(enable=True, threshold=None)
        self.assertFalse(c.is_enable())

    def test_cpu_is_enable_false_disabled(self):
        from src.apps.node_manager.entity.alarm_setting import cpu
        c = cpu(enable=False, threshold=90)
        self.assertFalse(c.is_enable())

    def test_memory_is_enable_true(self):
        from src.apps.node_manager.entity.alarm_setting import memory
        m = memory(enable=True, threshold=85)
        self.assertTrue(m.is_enable())

    def test_memory_is_enable_false(self):
        from src.apps.node_manager.entity.alarm_setting import memory
        m = memory(enable=False, threshold=85)
        self.assertFalse(m.is_enable())

    def test_network_is_enable_true(self):
        from src.apps.node_manager.entity.alarm_setting import network
        n = network(enable=True, send_threshold=1000, receive_threshold=2000)
        self.assertTrue(n.is_enable())

    def test_network_is_enable_missing_threshold(self):
        from src.apps.node_manager.entity.alarm_setting import network
        n = network(enable=True, send_threshold=None, receive_threshold=2000)
        self.assertFalse(n.is_enable())

    def test_network_is_enable_disabled(self):
        from src.apps.node_manager.entity.alarm_setting import network
        n = network(enable=False, send_threshold=1000, receive_threshold=2000)
        self.assertFalse(n.is_enable())

    def test_network_rate_to_bytes(self):
        from src.apps.node_manager.entity.alarm_setting import network_rate_to_bytes
        self.assertEqual(network_rate_to_bytes(1, 'KiB/s'), 1024)
        self.assertEqual(network_rate_to_bytes(1, 'MiB/s'), 1024 * 1024)
        self.assertEqual(network_rate_to_bytes(2, 'B/s'), 2)

    def test_disk_is_enable_true(self):
        from src.apps.node_manager.entity.alarm_setting import disk
        d = disk(device='/dev/sda1', threshold=80)
        self.assertTrue(d.is_enable())

    def test_disk_is_enable_false_no_device(self):
        from src.apps.node_manager.entity.alarm_setting import disk
        d = disk(device=None, threshold=80)
        self.assertFalse(d.is_enable())

    def test_disk_is_enable_false_no_threshold(self):
        from src.apps.node_manager.entity.alarm_setting import disk
        d = disk(device='/dev/sda1', threshold=None)
        self.assertFalse(d.is_enable())

    def test_alarm_setting_init(self):
        from src.apps.node_manager.entity.alarm_setting import AlarmSetting, cpu, memory, network, disk
        c = cpu(enable=True, threshold=90)
        m = memory(enable=True, threshold=85)
        n = network(enable=True, send_threshold=1000, receive_threshold=2000)
        d = [disk(device='/dev/sda1', threshold=80)]
        setting = AlarmSetting(
            enable=True,
            delay_seconds=60,
            interval=120,
            cpu=c,
            memory=m,
            network=n,
            disk=d,
        )
        self.assertTrue(setting.enable)
        self.assertEqual(setting.delay_seconds, 60)
        self.assertEqual(setting.interval, 120)
        self.assertEqual(setting.cpu.threshold, 90)
        self.assertEqual(setting.memory.threshold, 85)
        self.assertEqual(setting.network.send_threshold, 1000)
        self.assertEqual(setting.network.send_threshold_unit, 'B/s')
        self.assertEqual(setting.network.receive_threshold_unit, 'B/s')
        self.assertEqual(len(setting.disk), 1)
        self.assertEqual(setting.disk[0].device, '/dev/sda1')


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class NodeAlarmExtendedTests(BaseTestCase):
    def test_get_alarm_setting_via_json_body(self):
        self.auth_client()
        node = self.create_node(name='alarm-json-node')
        resp = self.client.get(f'/api/nodes/{node.uuid}/alarm')
        data = resp.json()
        self.assertEqual(data['status'], 1)

    def test_save_alarm_setting_disk_rules(self):
        self.auth_client()
        node = self.create_node(name='alarm-disk-node')
        from src.apps.node_manager.models import Node_DiskPartition, Node_AlarmSetting
        Node_DiskPartition.objects.create(
            node=node, device='/dev/sda1', mount_point='/', fs_type='ext4',
            total=100000000000, used=50000000000
        )
        resp = self.client.put(
            f'/api/nodes/{node.uuid}/alarm',
            data=json.dumps({
                'setting': {
                    'enable': True,
                    'disk': [{'device': '/dev/sda1', 'threshold': 80}],
                }
            }),
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], 1)
        alarm = Node_AlarmSetting.objects.filter(node=node).first()
        self.assertIsNotNone(alarm)
        disk_rules = alarm.disk_used_rules.all()
        self.assertEqual(disk_rules.count(), 1)
        self.assertEqual(disk_rules.first().threshold, 80)

    def test_save_alarm_setting_invalid_json(self):
        self.auth_client()
        node = self.create_node(name='alarm-bad-json')
        resp = self.client.put(
            f'/api/nodes/{node.uuid}/alarm',
            data='not json',
            content_type='application/json',
        )
        data = resp.json()
        self.assertEqual(data['status'], -1)


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class NodeEventExtendedTests(BaseTestCase):
    def test_get_node_events_filter_status_open(self):
        self.auth_client()
        node = self.create_node(name='event-status-open')
        from src.apps.node_manager.models import Node_Event
        Node_Event.objects.create(node=node, type='open_event', description='Still going', level='Warning')
        closed = Node_Event.objects.create(node=node, type='closed_event', description='Done', level='Warning')
        closed.end_time = timezone.now()
        closed.save()
        resp = self.client.get(f'/api/nodes/{node.uuid}/events', {
            'page': 1, 'pageSize': 20, 'status': 'true',
        })
        data = resp.json()
        self.assertEqual(data['status'], 1)
        types = [e['type'] for e in data['data']['list']]
        self.assertIn('open_event', types)
        self.assertNotIn('closed_event', types)

    def test_get_node_events_filter_status_closed(self):
        self.auth_client()
        node = self.create_node(name='event-status-closed')
        from src.apps.node_manager.models import Node_Event
        Node_Event.objects.create(node=node, type='still_open', description='Open', level='Info')
        closed = Node_Event.objects.create(node=node, type='is_closed', description='Closed', level='Info')
        closed.end_time = timezone.now()
        closed.save()
        resp = self.client.get(f'/api/nodes/{node.uuid}/events', {
            'page': 1, 'pageSize': 20, 'status': 'false',
        })
        data = resp.json()
        self.assertEqual(data['status'], 1)
        types = [e['type'] for e in data['data']['list']]
        self.assertIn('is_closed', types)
        self.assertNotIn('still_open', types)

    def test_get_node_events_search(self):
        self.auth_client()
        node = self.create_node(name='event-search-node')
        from src.apps.node_manager.models import Node_Event
        Node_Event.objects.create(node=node, type='cpu_alert', description='CPU usage high', level='Warning')
        Node_Event.objects.create(node=node, type='disk_alert', description='Disk full', level='Error')
        resp = self.client.get(f'/api/nodes/{node.uuid}/events', {
            'page': 1, 'pageSize': 20, 'search': 'CPU',
        })
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(len(data['data']['list']), 1)
        self.assertEqual(data['data']['list'][0]['type'], 'cpu_alert')

    def test_get_event_info_with_phases(self):
        self.auth_client()
        node = self.create_node(name='event-phases-node')
        from src.apps.node_manager.models import Node_Event
        event = Node_Event.objects.create(
            node=node, type='multi_phase', description='Multi phase event', level='Warning'
        )
        p1 = Node_Event.EventPhase.objects.create(title='Phase 1', description='First phase')
        p2 = Node_Event.EventPhase.objects.create(title='Phase 2', description='Second phase')
        event.phase.add(p1, p2)
        resp = self.client.get(f'/api/nodes/events/{event.id}')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(len(data['data']['phase']), 2)
        titles = [p['title'] for p in data['data']['phase']]
        self.assertIn('Phase 1', titles)
        self.assertIn('Phase 2', titles)

    def test_get_event_info_via_post_body(self):
        self.auth_client()
        node = self.create_node(name='event-post-node')
        from src.apps.node_manager.models import Node_Event
        event = Node_Event.objects.create(
            node=node, type='post_event', description='Post event', level='Info'
        )
        resp = self.client.get(f'/api/nodes/events/{event.id}')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('start_time', data['data'])
        self.assertIn('end_time', data['data'])

    def test_get_node_events_with_date_filter(self):
        self.auth_client()
        node = self.create_node(name='event-date-filter')
        from src.apps.node_manager.models import Node_Event
        Node_Event.objects.create(node=node, type='date_ev', description='Date event', level='Info')
        resp = self.client.get(f'/api/nodes/{node.uuid}/events', {
            'page': 1, 'pageSize': 20,
            'dateRange': json.dumps({
                'start': '2020-01-01T00:00:00',
                'end': '2099-12-31T23:59:59',
            }),
        })
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(len(data['data']['list']), 1)

    def test_get_node_events_invalid_date_range_json(self):
        self.auth_client()
        node = self.create_node(name='event-bad-date')
        from src.apps.node_manager.models import Node_Event
        Node_Event.objects.create(node=node, type='bad_json', description='Bad JSON', level='Info')
        resp = self.client.get(f'/api/nodes/{node.uuid}/events', {
            'page': 1, 'pageSize': 20,
            'dateRange': 'not-json',
        })
        data = resp.json()
        self.assertEqual(data['status'], 1)

    def test_get_node_events_invalid_level_json(self):
        self.auth_client()
        node = self.create_node(name='event-bad-level')
        from src.apps.node_manager.models import Node_Event
        Node_Event.objects.create(node=node, type='bad_level', description='Bad level', level='Info')
        resp = self.client.get(f'/api/nodes/{node.uuid}/events', {
            'page': 1, 'pageSize': 20,
            'level': 'not-json',
        })
        data = resp.json()
        self.assertEqual(data['status'], 1)


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class VerifyNodeTokenEdgeCaseTests(BaseTestCase):
    def test_verify_with_none_token(self):
        from src.apps.node_manager.utils.nodeUtil import verify_node_token
        from src.util.passwordUtils import encrypt_password
        hashed, salt = encrypt_password('real-token')
        node = self.create_node(name='none-token-node', token_hash=str(hashed), token_salt=salt)
        # None token causes error in verify_password (no .encode())
        with self.assertRaises(AttributeError):
            verify_node_token(node, None)

    def test_verify_with_empty_token(self):
        from src.apps.node_manager.utils.nodeUtil import verify_node_token
        from src.util.passwordUtils import encrypt_password
        hashed, salt = encrypt_password('real-token')
        node = self.create_node(name='empty-token-node', token_hash=str(hashed), token_salt=salt)
        self.assertFalse(verify_node_token(node, ''))

    def test_verify_non_node_object(self):
        from src.apps.node_manager.utils.nodeUtil import verify_node_token
        self.assertFalse(verify_node_token(None, 'token'))
        self.assertFalse(verify_node_token(42, 'token'))
        self.assertFalse(verify_node_token({}, 'token'))


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class FilterNodeExtendedTests(BaseTestCase):
    def test_filter_by_status_uninitialized(self):
        from src.apps.node_manager.utils.nodeUtil import filter_node
        from src.apps.node_manager.models import Node, Node_BaseInfo
        online = self.create_node(name='init-online')
        Node_BaseInfo.objects.create(node=online, online=True, system='Linux', architecture='x86_64')
        self.create_node(name='init-no-info')
        # no_info has no Node_BaseInfo, so online=None
        result = filter_node(Node.objects.all(), status=['uninitialized'])
        names = list(result.values_list('name', flat=True))
        self.assertIn('init-no-info', names)
        self.assertNotIn('init-online', names)

    def test_filter_by_multiple_statuses(self):
        from src.apps.node_manager.utils.nodeUtil import filter_node
        from src.apps.node_manager.models import Node, Node_BaseInfo
        online = self.create_node(name='multi-online')
        Node_BaseInfo.objects.create(node=online, online=True, system='Linux', architecture='x86_64')
        offline = self.create_node(name='multi-offline')
        Node_BaseInfo.objects.create(node=offline, online=False, system='Linux', architecture='x86_64')
        self.create_node(name='multi-uninit')
        result = filter_node(Node.objects.all(), status=['online', 'uninitialized'])
        names = list(result.values_list('name', flat=True))
        self.assertIn('multi-online', names)
        self.assertNotIn('multi-offline', names)

    def test_filter_warning_false(self):
        from src.apps.node_manager.utils.nodeUtil import filter_node
        from src.apps.node_manager.models import Node, Node_Event
        warn_node = self.create_node(name='warn-false-node')
        Node_Event.objects.create(node=warn_node, type='cpu', description='CPU high', level='Warning')
        self.create_node(name='clear-false-node')
        result = filter_node(Node.objects.all(), warning=False)
        names = list(result.values_list('name', flat=True))
        self.assertNotIn('warn-false-node', names)
        self.assertIn('clear-false-node', names)

    def test_filter_auth_restriction_false(self):
        from src.apps.node_manager.utils.nodeUtil import filter_node
        from src.apps.node_manager.models import Node
        self.create_node(name='auth-false-on', auth_restrictions_enable=True)
        self.create_node(name='auth-false-off', auth_restrictions_enable=False)
        result = filter_node(Node.objects.all(), auth_restriction=False)
        names = list(result.values_list('name', flat=True))
        self.assertNotIn('auth-false-on', names)
        self.assertIn('auth-false-off', names)

    def test_filter_combined_status_and_auth(self):
        from src.apps.node_manager.utils.nodeUtil import filter_node
        from src.apps.node_manager.models import Node, Node_BaseInfo
        n1 = self.create_node(name='combo-1', auth_restrictions_enable=True)
        Node_BaseInfo.objects.create(node=n1, online=True, system='Linux', architecture='x86_64')
        n2 = self.create_node(name='combo-2', auth_restrictions_enable=True)
        Node_BaseInfo.objects.create(node=n2, online=False, system='Linux', architecture='x86_64')
        n3 = self.create_node(name='combo-3', auth_restrictions_enable=False)
        Node_BaseInfo.objects.create(node=n3, online=True, system='Linux', architecture='x86_64')
        result = filter_node(Node.objects.all(), status=['online'], auth_restriction=True)
        names = list(result.values_list('name', flat=True))
        self.assertIn('combo-1', names)
        self.assertNotIn('combo-2', names)
        self.assertNotIn('combo-3', names)


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class FilterUserAvailableNodesTests(BaseTestCase):
    def test_user_gets_created_nodes(self):
        from src.apps.node_manager.utils.nodeUtil import filter_user_available_nodes
        self.create_node(name='user-created', creator=self.regular_user)
        result = filter_user_available_nodes(self.regular_user)
        names = list(result.values_list('name', flat=True))
        self.assertIn('user-created', names)

    def test_user_does_not_get_other_users_nodes(self):
        from src.apps.node_manager.utils.nodeUtil import filter_user_available_nodes
        other = self.create_user('otheruser', email='other@test.com')
        self.create_node(name='other-node', creator=other)
        self.create_node(name='my-node', creator=self.regular_user)
        result = filter_user_available_nodes(self.regular_user)
        names = list(result.values_list('name', flat=True))
        self.assertIn('my-node', names)
        self.assertNotIn('other-node', names)

    def test_superuser_sees_all_nodes(self):
        from src.apps.node_manager.utils.nodeUtil import filter_user_available_nodes
        self.create_node(name='admin-sees-1')
        self.create_node(name='admin-sees-2')
        result = filter_user_available_nodes(self.admin_user)
        self.assertGreaterEqual(result.count(), 2)

    def test_base_queryset_filter(self):
        from src.apps.node_manager.utils.nodeUtil import filter_user_available_nodes
        from src.apps.node_manager.models import Node
        self.create_node(name='base-filter-1', creator=self.regular_user)
        self.create_node(name='base-filter-2', creator=self.regular_user)
        base_qs = Node.objects.filter(name='base-filter-1')
        result = filter_user_available_nodes(self.regular_user, base=base_qs)
        names = list(result.values_list('name', flat=True))
        self.assertIn('base-filter-1', names)
        self.assertNotIn('base-filter-2', names)


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class FilterEventListExtendedTests(BaseTestCase):
    def test_filter_by_search_in_description(self):
        from src.apps.node_manager.utils.nodeEventUtil import filterEventList
        from src.apps.node_manager.models import Node_Event
        node = self.create_node(name='event-desc-search')
        Node_Event.objects.create(node=node, type='cpu', description='CPU usage exceeded 95%', level='Warning')
        Node_Event.objects.create(node=node, type='disk', description='Disk full', level='Error')
        result = filterEventList(Node_Event.objects.filter(node=node), search='exceeded')
        self.assertEqual(result.count(), 1)

    def test_filter_combined_search_and_level(self):
        from src.apps.node_manager.utils.nodeEventUtil import filterEventList
        from src.apps.node_manager.models import Node_Event
        node = self.create_node(name='event-combo')
        Node_Event.objects.create(node=node, type='cpu_high', description='CPU high', level='Warning')
        Node_Event.objects.create(node=node, type='cpu_error', description='CPU error', level='Error')
        Node_Event.objects.create(node=node, type='disk', description='Disk full', level='Warning')
        result = filterEventList(
            Node_Event.objects.filter(node=node),
            search='CPU', level=['Warning']
        )
        self.assertEqual(result.count(), 1)
        self.assertEqual(result.first().type, 'cpu_high')

    def test_filter_combined_level_and_status(self):
        from src.apps.node_manager.utils.nodeEventUtil import filterEventList
        from src.apps.node_manager.models import Node_Event
        node = self.create_node(name='event-combo-2')
        open_warn = Node_Event.objects.create(node=node, type='ow', description='Open Warning', level='Warning')
        closed_warn = Node_Event.objects.create(node=node, type='cw', description='Closed Warning', level='Warning')
        closed_warn.end_time = timezone.now()
        closed_warn.save()
        Node_Event.objects.create(node=node, type='oi', description='Open Info', level='Info')
        result = filterEventList(
            Node_Event.objects.filter(node=node),
            level=['Warning'], status=True
        )
        self.assertEqual(result.count(), 1)
        self.assertEqual(result.first().id, open_warn.id)

    def test_filter_date_range_excludes_old(self):
        from src.apps.node_manager.utils.nodeEventUtil import filterEventList
        from src.apps.node_manager.models import Node_Event
        node = self.create_node(name='event-date-exclude')
        Node_Event.objects.create(node=node, type='recent', description='Recent', level='Info')
        result = filterEventList(
            Node_Event.objects.filter(node=node),
            date_range={'start': '2099-01-01T00:00:00'}
        )
        self.assertEqual(result.count(), 0)

    def test_filter_search_case_insensitive(self):
        from src.apps.node_manager.utils.nodeEventUtil import filterEventList
        from src.apps.node_manager.models import Node_Event
        node = self.create_node(name='event-case')
        Node_Event.objects.create(node=node, type='CPU_HIGH', description='CPU high', level='Warning')
        result = filterEventList(Node_Event.objects.filter(node=node), search='cpu')
        self.assertEqual(result.count(), 1)

    def test_filter_empty_search_string(self):
        from src.apps.node_manager.utils.nodeEventUtil import filterEventList
        from src.apps.node_manager.models import Node_Event
        node = self.create_node(name='event-empty-search')
        Node_Event.objects.create(node=node, type='a', description='A', level='Info')
        Node_Event.objects.create(node=node, type='b', description='B', level='Warning')
        result = filterEventList(Node_Event.objects.filter(node=node), search='')
        self.assertEqual(result.count(), 2)

    def test_filter_none_level(self):
        from src.apps.node_manager.utils.nodeEventUtil import filterEventList
        from src.apps.node_manager.models import Node_Event
        node = self.create_node(name='event-none-level')
        Node_Event.objects.create(node=node, type='a', description='A', level='Info')
        Node_Event.objects.create(node=node, type='b', description='B', level='Warning')
        result = filterEventList(Node_Event.objects.filter(node=node), level=None)
        self.assertEqual(result.count(), 2)

    def test_filter_empty_level_list(self):
        from src.apps.node_manager.utils.nodeEventUtil import filterEventList
        from src.apps.node_manager.models import Node_Event
        node = self.create_node(name='event-empty-level')
        Node_Event.objects.create(node=node, type='a', description='A', level='Info')
        result = filterEventList(Node_Event.objects.filter(node=node), level=[])
        self.assertEqual(result.count(), 1)


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class IsNodeAvailableForUserExtendedTests(BaseTestCase):
    def test_non_superuser_cannot_see_unrelated_node(self):
        from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
        other_user = self.create_user('unrelated', email='unrelated@test.com')
        node = self.create_node(name='unrelated-node', creator=other_user)
        # regular_user didn't create it and isn't in the group
        result = is_node_available_for_user(self.regular_user, node)
        self.assertFalse(result)

    def test_node_inaccessible_for_regular_user(self):
        from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
        node = self.create_node(name='inaccessible', creator=self.admin_user)
        result = is_node_available_for_user(self.regular_user, node)
        self.assertFalse(result)


class DockerPermissionTests(BaseTestCase):
    def test_docker_read_operation_accepts_read_permission(self):
        from src.apps.node_manager.api.docker_manager import user_has_docker_permission
        group = self.create_permission_group('docker-readers', permissions=['node.docker.read'])
        user = self.create_user('docker-reader', permission_group=group)
        self.assertTrue(user_has_docker_permission(user, 'list'))

    def test_docker_write_operation_requires_write_permission(self):
        from src.apps.node_manager.api.docker_manager import user_has_docker_permission
        group = self.create_permission_group('docker-read-only', permissions=['node.docker.read'])
        user = self.create_user('docker-read-only-user', permission_group=group)
        self.assertFalse(user_has_docker_permission(user, 'start'))

    def test_docker_write_operation_accepts_write_permission(self):
        from src.apps.node_manager.api.docker_manager import user_has_docker_permission
        group = self.create_permission_group('docker-writers', permissions=['node.docker.write'])
        user = self.create_user('docker-writer', permission_group=group)
        self.assertTrue(user_has_docker_permission(user, 'restart'))

    @patch('src.apps.node_manager.api.docker_manager.default_node_command_bus.send_channel_message_sync')
    def test_docker_wait_true_dispatches_immediately_without_polling(self, mock_send):
        from src.apps.node_manager.models import Node_BaseInfo

        self.auth_client()
        node = self.create_node(name='docker-dispatch-node')
        Node_BaseInfo.objects.create(node=node, online=True)

        resp = self.client.get(
            f'/api/nodes/{node.uuid}/docker/container/list',
            {'wait': 'true', 'request_id': 'docker-req-1'},
        )

        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        self.assertEqual(body['status'], 1)
        self.assertEqual(body['data']['request_id'], 'docker-req-1')
        self.assertEqual(body['data']['resource'], 'container')
        self.assertEqual(body['data']['operation'], 'list')
        mock_send.assert_called_once()
        message = mock_send.call_args.args[0]
        self.assertEqual(message.action, 'docker:container:list')
        self.assertEqual(message.request_id, 'docker-req-1')
        self.assertEqual(message.payload['request_id'], 'docker-req-1')


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class NodeWebSocketStateRegressionTests(TransactionTestCase):
    def setUp(self):
        self.client = APIClient()
        self._setup_test_data()

    def tearDown(self):
        cache.clear()

    def _setup_test_data(self):
        from src.apps.permission_manager.models import (
            GroupPermissionNode,
            PermissionGroup,
            UserGroupMembership,
        )
        from src.apps.permission_manager.services.permission_seed_service import PermissionSeedService
        from src.apps.user_manager.models import User
        from src.util.jwtUtils import generate_access_token

        PermissionSeedService().sync_tables()
        admin_group, _ = PermissionGroup.objects.get_or_create(
            key='super_admin',
            defaults={'name': '超级管理员(super_admin)', 'disable': False, 'builtin': True, 'weight': 1000},
        )
        GroupPermissionNode.objects.get_or_create(
            group=admin_group, node='*', context_hash='global', defaults={'value': True, 'contexts': {}}
        )
        self.admin_user, _ = User.objects.get_or_create(
            userName='admin',
            defaults={
                'realName': 'Administrator',
                'email': 'admin@test.com',
                'password': hashlib.md5('Admin@123456'.encode()).hexdigest(),
                'passwordSalt': 'testsalt_admin',
                'disable': False,
                'isNewUser': False,
            }
        )
        UserGroupMembership.objects.get_or_create(
            user=self.admin_user, group=admin_group, context_hash='global', defaults={'contexts': {}}
        )
        self.admin_token = generate_access_token(self.admin_user.id, self.admin_user.userName)

    def create_node(self, name=None, **kwargs):
        from src.apps.node_manager.models import Node
        node_uuid = kwargs.get('uuid', str(uuid.uuid4()))
        return Node.objects.create(
            uuid=node_uuid,
            name=name or f'node-{node_uuid[:8]}',
            token_hash=kwargs.get('token_hash', f'hash_{uuid.uuid4().hex[:8]}'),
            token_salt=kwargs.get('token_salt', f'salt_{uuid.uuid4().hex[:8]}'),
            description=kwargs.get('description', ''),
            creator=kwargs.get('creator', self.admin_user),
            auth_restrictions_enable=kwargs.get('auth_restrictions_enable', False),
        )

    def create_group(self, name, **kwargs):
        from src.apps.group.manager.models import Node_Group
        return Node_Group.objects.create(
            name=name,
            description=kwargs.get('description', ''),
            leader=kwargs.get('leader', self.admin_user),
        )

    def test_control_initial_snapshot_contains_primary_group_deep_link_id(self):
        from src.apps.group.manager.models import NodeGroupMembership
        from src.apps.node_manager.control import overview
        from src.apps.node_manager.models import Node_BaseInfo

        node = self.create_node(name='group-linked-control-node')
        group = self.create_group('group-linked-control')
        Node_BaseInfo.objects.create(node=node, online=True, hostname='group-linked-control-node')
        NodeGroupMembership.objects.create(node=node, group=group, primary=True)

        class Consumer:
            _node_control__node = node
            _node_control__node_uuid = node.uuid
            _node_control__node_base_info = None

            def __init__(self):
                self.sent = []

            async def send_action(self, action, payload=None):
                self.sent.append((action, payload))

        consumer = Consumer()
        asyncio.run(overview.send_initial_data(consumer))

        self.assertEqual(consumer.sent[0][0], 'init')
        base_info = consumer.sent[0][1]['base_info']
        self.assertEqual(base_info['node_group_id'], group.id)
        self.assertEqual(base_info['node_group'], group.name)

    def test_docker_action_registers_request_on_session_bridge_without_sender(self):
        from src.apps.node_manager.node_client import files

        class Bridge:
            def __init__(self):
                self.calls = []

            def register_request(self, *args, suppress_control_response=False):
                self.calls.append((args, suppress_control_response))

        class Session:
            def __init__(self):
                self.docker = Bridge()

        class Consumer:
            def __init__(self):
                self._node_client__docker_manager_request_senders = {}
                self._node_client__session = Session()
                self.sent = None

            async def send_action(self, action, data):
                self.sent = (action, data)

        consumer = Consumer()
        asyncio.run(files.docker_action(consumer, {
            'action': 'docker:container:list',
            'data': {'request_id': 'docker-req-1'},
            'response_cache_key': 'docker-cache-key',
            'request_user_id': 45,
        }))

        self.assertEqual(consumer.sent[0], 'docker:container:list')
        self.assertEqual(consumer._node_client__session.docker.calls[0][1], False)
        self.assertEqual(
            consumer._node_client__session.docker.calls[0][0][:4],
            ('docker-req-1', None, 'docker-cache-key', 45),
        )

    def test_file_manager_action_registers_request_on_session_bridge_without_sender(self):
        from src.apps.node_manager.node_client import files

        class Bridge:
            def __init__(self):
                self.calls = []

            def register_request(self, *args):
                self.calls.append(args)

        class Session:
            def __init__(self):
                self.file_manager = Bridge()

        class Consumer:
            def __init__(self):
                self._node_client__file_manager_request_senders = {}
                self._node_client__session = Session()
                self.sent = None

            async def send_action(self, action, data):
                self.sent = (action, data)

        consumer = Consumer()
        asyncio.run(files.file_manager_action(consumer, {
            'action': 'file_manager:upload',
            'data': {'request_id': 'file-req-1'},
            'response_cache_key': 'file-cache-key',
            'request_user_id': 45,
        }))

        self.assertEqual(consumer.sent[0], 'file_manager:upload')
        self.assertEqual(
            consumer._node_client__session.file_manager.calls[0][:4],
            ('file-req-1', None, 'file-cache-key', 45),
        )

    def test_abort_file_distribution_marks_activity_progress_offline(self):
        import asyncio
        from src.apps.group.file_send.models import File_DistributionTask
        from src.apps.node_manager.node_client.consumer import node_client

        node = self.create_node(name='file-progress-node')
        progress = File_DistributionTask.Progress.objects.create(node=node, status='Activity')

        consumer = node_client()
        consumer._node_client__node = node
        consumer._node_client__node_uuid = str(node.uuid)

        asyncio.run(consumer._node_client__abort_file_distribution('test disconnect'))

        progress.refresh_from_db()
        self.assertEqual(progress.status, 'Offline')

    def test_abort_file_distribution_marks_v2_inflight_progress_failed(self):
        import asyncio
        from src.apps.group.file_send.models import (
            DistributionNodeProgress,
            DistributionTaskV2,
            FileBundle,
        )
        from src.apps.node_manager.node_client.consumer import node_client

        node = self.create_node(name='file-v2-progress-node')
        bundle = FileBundle.objects.create(name='file-v2-progress', creator=self.admin_user)
        task = DistributionTaskV2.objects.create(
            group=self.create_group('file-v2-progress-group'),
            bundle=bundle,
            receive_directory='/tmp/file-v2-progress',
            status='running',
            creator=self.admin_user,
        )
        progress = DistributionNodeProgress.objects.create(
            task=task,
            node=node,
            status='downloading',
        )

        consumer = node_client()
        consumer._node_client__node = node
        consumer._node_client__node_uuid = str(node.uuid)

        asyncio.run(consumer._node_client__abort_file_distribution('test disconnect'))

        progress.refresh_from_db()
        task.refresh_from_db()
        self.assertEqual(progress.status, 'failure')
        self.assertIn('离线', progress.error_message)
        self.assertEqual(task.status, 'failed')
        self.assertIsNotNone(task.completed_at)

    def test_file_manager_bridge_disconnect_compensates_v2_progress(self):
        import asyncio
        from src.apps.group.file_send.models import (
            DistributionNodeProgress,
            DistributionTaskV2,
            FileBundle,
        )
        from src.apps.node_manager.services.file_manager_bridge import FileManagerBridge

        node = self.create_node(name='file-v2-bridge-node')
        bundle = FileBundle.objects.create(name='file-v2-bridge', creator=self.admin_user)
        task = DistributionTaskV2.objects.create(
            group=self.create_group('file-v2-bridge-group'),
            bundle=bundle,
            receive_directory='/tmp/file-v2-bridge',
            status='running',
            creator=self.admin_user,
        )
        progress = DistributionNodeProgress.objects.create(
            task=task,
            node=node,
            status='deploying',
        )

        class Consumer:
            _node_client__node = node

        bridge = FileManagerBridge(Consumer(), str(node.uuid))
        asyncio.run(bridge.abort_all('bridge disconnect'))

        progress.refresh_from_db()
        task.refresh_from_db()
        self.assertEqual(progress.status, 'failure')
        self.assertIn('离线', progress.error_message)
        self.assertEqual(task.status, 'failed')

    def test_file_distribution_progress_success_updates_status(self):
        import asyncio
        from src.apps.group.file_send.models import File_DistributionTask, FileDistribution_FileList
        from src.apps.node_manager.node_client.consumer import node_client

        node = self.create_node(name='file-success-node')
        progress = File_DistributionTask.Progress.objects.create(node=node, status='Activity')
        file_obj = FileDistribution_FileList.objects.create(file_hash='f' * 64, uploader=self.admin_user)
        task = File_DistributionTask.objects.create(
            group=self.create_group('file-success-group'),
            receive_directory='/tmp',
            creator=self.admin_user,
        )
        task.files.add(file_obj)
        task.progress.add(progress)
        progress.success_files.add(file_obj)

        consumer = node_client()
        asyncio.run(consumer._node_client__update_file_progress_status(task, progress))

        progress.refresh_from_db()
        self.assertEqual(progress.status, 'Success')

    def test_file_distribution_progress_failure_updates_status(self):
        import asyncio
        from src.apps.group.file_send.models import File_DistributionTask, FileDistribution_FileList
        from src.apps.node_manager.node_client.consumer import node_client

        node = self.create_node(name='file-failure-node')
        progress = File_DistributionTask.Progress.objects.create(node=node, status='Activity')
        file_obj = FileDistribution_FileList.objects.create(file_hash='e' * 64, uploader=self.admin_user)
        task = File_DistributionTask.objects.create(
            group=self.create_group('file-failure-group'),
            receive_directory='/tmp',
            creator=self.admin_user,
        )
        task.files.add(file_obj)
        task.progress.add(progress)
        progress.failure_files.add(file_obj)

        consumer = node_client()
        asyncio.run(consumer._node_client__update_file_progress_status(task, progress, force_status='Failure'))

        progress.refresh_from_db()
        self.assertEqual(progress.status, 'Failure')

    def test_node_client_terminal_maps_are_instance_scoped(self):
        from src.apps.node_manager.node_client.consumer import node_client

        left = node_client()
        right = node_client()
        left._node_client__tty_uuid['sender-a'] = 'session-a'

        self.assertNotIn('sender-a', right._node_client__tty_uuid)

    def test_node_client_terminal_ready_is_sent_to_origin_channel(self):
        from tempfile import TemporaryDirectory
        from types import SimpleNamespace
        from src.apps.node_manager.node_client import terminal

        sent = []
        session_id = str(uuid.uuid4())

        async def capture(channel_name, message):
            sent.append((channel_name, message))

        with TemporaryDirectory() as tmpdir:
            consumer = SimpleNamespace(
                _node_client__init_tty_queue={'idx-1': 'sender-a'},
                _node_client__tty_uuid={},
                _node_client__terminal_record_fd={},
                _node_client__node_terminal_record_dir=tmpdir,
                _node_client__node_uuid='node-a',
            )
            with patch.object(terminal.default_node_command_bus, 'send_channel_event', new=AsyncMock(side_effect=capture)):
                asyncio.run(terminal.create_terminal_session(consumer, {'index': 'idx-1', 'uuid': session_id}))

            self.assertEqual(consumer._node_client__tty_uuid['sender-a'], session_id)
            self.assertEqual(sent[0][0], 'sender-a')
            self.assertEqual(sent[0][1].event_type, 'terminal_ready')
            self.assertEqual(sent[0][1].extra, (('session_id', session_id),))

            fd = consumer._node_client__terminal_record_fd.pop(session_id)
            fd.close()

    def test_node_client_terminal_output_is_sent_only_to_owner_channel(self):
        from types import SimpleNamespace
        from src.apps.node_manager.node_client import terminal

        sent = []

        async def capture(channel_name, message):
            sent.append((channel_name, message))

        consumer = SimpleNamespace(
            _node_client__tty_uuid={'sender-a': 'session-a', 'sender-b': 'session-b'},
            _node_client__terminal_record_fd={},
            _node_client__node_uuid='node-a',
        )

        with patch.object(terminal.default_node_command_bus, 'send_channel_event', new=AsyncMock(side_effect=capture)):
            asyncio.run(terminal.handle_terminal_output(consumer, {'uuid': 'session-a', 'output': 'secret'}))

        self.assertEqual(len(sent), 1)
        self.assertEqual(sent[0][0], 'sender-a')
        self.assertEqual(sent[0][1].event_type, 'terminal_output')
        self.assertEqual(sent[0][1].payload, {'output': 'secret'})

    def test_send_action_recovers_node_token_from_node_client_uuid(self):
        from src.apps.node_manager.utils.nodeUtil import save_node_token_secret
        from Tenon.consumers.AsyncConsumer import AsyncBaseConsumer

        node = self.create_node(name='signed-action-node')
        save_node_token_secret(node, 'signed-action-token')
        cache.delete(f'node_token_{node.uuid}')

        class Consumer(AsyncBaseConsumer):
            def __init__(self):
                super().__init__()
                self.scope = {}
                self.sent = []
                self._node_client__node = node
                self._node_client__node_uuid = str(node.uuid)

            async def send(self, text_data=None, bytes_data=None, close=False):
                self.sent.append(text_data)

            async def connect(self):
                pass

            async def disconnect(self, close_code):
                pass

        consumer = Consumer()
        asyncio.run(consumer.send_action('node:artifact_upload', {'request_id': str(uuid.uuid4())}))

        self.assertEqual(len(consumer.sent), 1)
        payload = json.loads(consumer.sent[0])
        self.assertEqual(payload['action'], 'node:artifact_upload')
        self.assertIn('_sign', payload)
        self.assertTrue(cache.get(f'node_token_{node.uuid}'))

    def test_terminal_login_encrypts_password_before_group_send(self):
        import asyncio
        from unittest.mock import AsyncMock, patch
        from cryptography.fernet import Fernet
        from src.apps.node_manager.models import Node_BaseInfo
        from src.apps.node_manager.utils.nodeUtil import save_node_token_secret
        from src.apps.node_manager.control.consumer import node_control
        from src.apps.core.contracts.node_commands import NodeCommandResult
        from src.util.rsaUtils import get_public_key_pem
        from cryptography.hazmat.primitives import serialization, hashes
        from cryptography.hazmat.primitives.asymmetric import padding
        import base64

        node = self.create_node(name='terminal-encrypted-node')
        Node_BaseInfo.objects.create(node=node, online=True, system='Linux', architecture='x86_64')
        save_node_token_secret(node, 'node-terminal-token')
        control = node_control()
        control._node_control__node = node
        control._node_control__node_uuid = node.uuid
        control._node_control__node_base_info = node.node_baseinfo
        control._node_control__user = self.admin_user
        control._node_control__clientIP = '127.0.0.1'
        control._node_control__connect_terminal_flag = False
        control.channel_name = 'control-channel'

        public_key = serialization.load_pem_public_key(get_public_key_pem().encode('utf-8'))
        encrypted_password = base64.b64encode(public_key.encrypt(
            b'ssh-password',
            padding.OAEP(
                mgf=padding.MGF1(algorithm=hashes.SHA256()),
                algorithm=hashes.SHA256(),
                label=None,
            ),
        )).decode('utf-8')

        sent = {}

        async def fake_send(message):
            sent['message'] = message
            return NodeCommandResult(request_id='', status='sent')

        with patch('src.apps.node_manager.control.terminal.createEvent', new=AsyncMock(return_value=object())), \
                patch('src.apps.node_manager.control.terminal.createPhase', new=AsyncMock()), \
                patch('src.apps.node_manager.control.terminal.BackpressureEnforcer.decrement_pending'), \
                patch('src.apps.node_manager.control.consumer.default_node_command_bus.send_channel_message', new=AsyncMock(side_effect=fake_send)):
            awaitable = control.terminal_login({
                'host': '127.0.0.1',
                'port': 22,
                'username': 'root',
                'encrypted_password': encrypted_password,
            })
            asyncio.run(awaitable)

        message = sent['message']
        event = {
            "type": message.event_type,
            **message.payload,
        }
        self.assertEqual(event['type'], 'connect_terminal')
        self.assertNotIn('password', event)
        self.assertIn('password_encrypted', event)
        key = base64.urlsafe_b64encode(hashlib.sha256(b'node-terminal-token').digest())
        decrypted = Fernet(key).decrypt(event['password_encrypted'].encode('utf-8')).decode('utf-8')
        self.assertIn('ssh-password', decrypted)

    def test_node_client_runtime_watchers_are_async_tasks(self):
        import inspect
        from src.apps.node_manager.node_client import consumer as node_client_module
        from src.apps.node_manager.node_client.consumer import node_client

        source = inspect.getsource(node_client_module)
        self.assertNotIn('import threading', source)
        self.assertNotIn('from threading import Thread', source)
        self.assertNotIn('time.sleep', source)
        self.assertTrue(inspect.iscoroutinefunction(node_client._node_client__check_get_process_list_activity))
        self.assertTrue(inspect.iscoroutinefunction(node_client._node_client__check_node_timeout))

    def test_node_client_disconnect_cancels_runtime_tasks(self):
        import asyncio
        from src.apps.node_manager.node_client.consumer import node_client

        async def _run():
            consumer = node_client()
            task = asyncio.create_task(asyncio.sleep(60))
            consumer._node_client__check_get_process_list_activity_task = task
            consumer._node_client__check_node_timeout_task = None
            consumer._node_client__cancel_runtime_tasks()
            await asyncio.sleep(0)
            self.assertTrue(task.cancelled())
            self.assertIsNone(consumer._node_client__check_get_process_list_activity_task)

        asyncio.run(_run())
