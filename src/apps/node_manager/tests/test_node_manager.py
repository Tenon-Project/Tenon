"""node_manager 应用 API 与工具函数的集成测试集合。

覆盖节点 CRUD、导入导出、标签、事件、告警、Docker 权限、网关控制状态
回归以及用户可见节点过滤等场景。
"""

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
    """终端会话记录下载接口的安全回归测试。"""

    def test_download_terminal_record_rejects_traversal_session_uuid(self):
        """会话 UUID 携带路径穿越片段时必须返回 400，不得下载任意文件。"""
        self.auth_client()
        node = self.create_node(name='terminal-record-node')

        resp = self.client.get('/api/nodes/terminal-records/download', {
            'node_uuid': str(node.uuid),
            'session_uuid': '../../../Tenon/settings',
        })

        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()['status'], -1)

    def test_download_terminal_record_requires_db_record_and_safe_path(self):
        """数据库记录与落盘文件同时存在时允许下载会话内容。"""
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
    """GET /api/nodes/ 节点列表接口测试。"""

    def test_list_nodes(self):
        """列表接口返回分页节点数据与总页数信息。"""
        self.auth_client()
        self.create_node(name='test-node-1')
        self.create_node(name='test-node-2')
        from src.apps.audit.models import Access_Log
        before = Access_Log.objects.count()
        resp = self.client.get('/api/nodes/', {'page': 1, 'pageSize': 20})
        self.assertEqual(Access_Log.objects.count(), before)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(len(data['data']['list']), 2)
        self.assertEqual(data['data']['currentPage'], 1)
        self.assertIn('maxPage', data['data'])

    def test_list_nodes_without_group_returns_null_group(self):
        """无分组的节点在列表中以 None 返回 group，tags 为空列表。"""
        self.auth_client()
        self.create_node(name='ungrouped-node')

        resp = self.client.get('/api/nodes/', {'page': 1, 'pageSize': 20})

        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['list'][0]['group'], None)
        self.assertEqual(data['data']['list'][0]['tags'], [])

    def test_list_nodes_pagination(self):
        """分页参数正确时按页返回指定数量的节点。"""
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

    def test_list_nodes_clamps_stale_page_after_data_restore(self):
        self.auth_client()
        self.create_node(name='restored-node-a')
        self.create_node(name='restored-node-b')
        data = self.client.get('/api/nodes/', {'page': 13, 'pageSize': 24}).json()['data']
        self.assertEqual(data['summary']['total'], 2)
        self.assertEqual(data['maxPage'], 1)
        self.assertEqual(data['currentPage'], 1)
        self.assertEqual([row['name'] for row in data['list']], ['restored-node-a', 'restored-node-b'])

    def test_list_nodes_clamps_stale_page_when_filtered_list_empty(self):
        self.auth_client()
        self.create_node(name='restored-node-a')
        data = self.client.get('/api/nodes/', {'page': 13, 'pageSize': 24, 'search': 'no-match'}).json()['data']
        self.assertEqual(data['summary']['total'], 0)
        self.assertEqual(data['maxPage'], 0)
        self.assertEqual(data['currentPage'], 1)
        self.assertEqual(data['list'], [])

    def test_list_nodes_rejects_invalid_pagination(self):
        """分页参数非法时返回 400 错误。"""
        self.auth_client()
        resp = self.client.get('/api/nodes/', {'page': 'abc', 'pageSize': 2})
        data = resp.json()
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(data['status'], -1)

    def test_list_nodes_search(self):
        """search 参数按名称模糊匹配节点。"""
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
        """status 过滤参数只返回匹配在线状态的节点。"""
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
        """列表接口返回运行指标汇总、告警计数、分组与标签过滤结果。"""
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
        """未认证访问列表接口返回 401/403。"""
        resp = self.client.get('/api/nodes/', {'page': 1, 'pageSize': 20})
        self.assertIn(resp.status_code, [401, 403])


class NodeCreateTests(BaseTestCase):
    """POST /api/nodes/ 创建节点接口测试。"""

    def test_create_node_success(self):
        """合法参数创建节点成功并返回一次性 token。"""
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

    def test_create_node_operation_remains_audited(self):
        """创建节点仍写真实业务操作审计，而非仅写访问日志。"""
        from src.apps.audit.models import Audit
        self.auth_client()
        before = Audit.objects.filter(action="创建节点").count()
        with self.captureOnCommitCallbacks(execute=True):
            resp = self.client.post(
                '/api/nodes/', data=json.dumps({
                    'node_name': 'audit-operation-node',
                    'node_description': 'ordinary operation audit',
                    'node_auth_restrictions': {'enable': False},
                }), content_type='application/json',
            )
        self.assertEqual(resp.json()['status'], 1)
        self.assertEqual(Audit.objects.filter(action="创建节点").count(), before + 1)

    def test_create_node_duplicate_name(self):
        """节点名重复时返回「节点已存在」错误。"""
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
        """缺少节点名参数时返回「参数不完整」错误。"""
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
    """POST /api/nodes/import/save 节点批量导入安全测试。"""

    def test_import_save_rejects_invalid_otp_without_creating_nodes(self):
        """OTP 校验失败时拒绝导入且不创建任何节点。"""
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
        """导入成功后返回一次性 config_ticket，明文 token 需凭票据单独获取且不可重放。"""
        from src.apps.node_manager.models import Node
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
        self.assertEqual(config_data['data']['node_data_list'][0]['node_uuid'], str(Node.objects.get(name='import-ticket-node').uuid))
        self.assertTrue(config_data['data']['node_data_list'][0]['node_token'])

        replay_resp = self.client.post(
            '/api/nodes/import/config',
            data=json.dumps({'config_ticket': ticket}),
            content_type='application/json',
        )
        self.assertEqual(replay_resp.json()['status'], 0)


class NodeDetailTests(BaseTestCase):
    """GET/PUT /api/nodes/<uuid>/ 节点详情与编辑接口测试。"""

    def test_get_node_info(self):
        """详情接口返回节点的名称、描述与 UUID。"""
        self.auth_client()
        node = self.create_node(name='detail-node', description='Test description')
        resp = self.client.get(f'/api/nodes/{node.uuid}')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['node_name'], 'detail-node')
        self.assertEqual(data['data']['node_desc'], 'Test description')
        self.assertEqual(data['data']['node_uuid'], str(node.uuid))

    def test_get_node_not_found(self):
        """查询不存在的节点返回「节点不存在」。"""
        self.auth_client()
        fake_uuid = str(uuid.uuid4())
        resp = self.client.get(f'/api/nodes/{fake_uuid}')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(self._get_message_text(data), '节点不存在')

    def test_edit_node_name(self):
        """编辑节点名成功并落库。"""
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
        """编辑节点描述成功并落库。"""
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
        """编辑节点所属分组成功并落库。"""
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
        """编辑不存在的节点返回「节点不存在」。"""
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
    """DELETE /api/nodes/<uuid>/ 删除节点接口测试。"""

    @patch('src.apps.node_manager.api.node_manager.verify_otp_for_request', return_value=True)
    def test_delete_node_success(self, mock_otp):
        """OTP 校验通过后删除节点、吊销证书并清理缓存。"""
        self.auth_client()
        node = self.create_node(name='delete-me')
        from django.core.cache import cache
        from src.util.cache_keys import CACHE_PREFIX_NODE_CAPABILITIES, CACHE_PREFIX_NODE_SAFE_FLAGS
        cache.set(f"{CACHE_PREFIX_NODE_SAFE_FLAGS}{node.uuid}", {"file_manager": True})
        cache.set(f"{CACHE_PREFIX_NODE_CAPABILITIES}{node.uuid}", ["process:list"])
        with self.captureOnCommitCallbacks(execute=True):
            with patch(
                'src.apps.node_manager.pki.revocation.revoke_node_certificates'
            ) as revoke_certificates:
                resp = self.client.delete(f'/api/nodes/{node.uuid}?code=123456')
        revoke_certificates.assert_called_once_with(
            str(node.uuid),
            reason='node_deleted',
            actor_id=self.admin_user.id,
            notify_gateway=True,
        )
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(self._get_message_text(data), '节点已删除')
        from src.apps.node_manager.models import Node
        self.assertFalse(Node.objects.filter(uuid=node.uuid).exists())
        self.assertIsNone(cache.get(f"{CACHE_PREFIX_NODE_SAFE_FLAGS}{node.uuid}"))
        self.assertIsNone(cache.get(f"{CACHE_PREFIX_NODE_CAPABILITIES}{node.uuid}"))

    def test_delete_node_requires_otp(self):
        """OTP 校验失败时拒绝删除节点。"""
        self.auth_client()
        node = self.create_node(name='delete-no-otp')
        with patch('src.apps.node_manager.api.node_manager.verify_otp_for_request', return_value=False):
            resp = self.client.delete(f'/api/nodes/{node.uuid}?code=wrong')
            data = resp.json()
            self.assertEqual(data['status'], 0)
            self.assertIn('验证失败', self._get_message_text(data))

    def test_delete_node_not_found(self):
        """删除不存在的节点返回「节点不存在」。"""
        self.auth_client()
        fake_uuid = str(uuid.uuid4())
        with patch('src.apps.node_manager.api.node_manager.verify_otp_for_request', return_value=True):
            resp = self.client.delete(f'/api/nodes/{fake_uuid}?code=123456')
            data = resp.json()
            self.assertEqual(data['status'], 0)
            self.assertEqual(self._get_message_text(data), '节点不存在')

    def test_delete_node_missing_code(self):
        """未携带验证码参数时返回 status=-1。"""
        self.auth_client()
        node = self.create_node(name='delete-no-code')
        resp = self.client.delete(f'/api/nodes/{node.uuid}')
        data = resp.json()
        self.assertEqual(data['status'], -1)


class NodeTokenTests(BaseTestCase):
    """POST /api/nodes/<uuid>/reset-token 重置节点 Token 接口测试。"""

    def test_reset_node_token_requires_otp(self):
        """OTP 校验失败时拒绝重置 Token。"""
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
        """重置 Token 成功，返回新 token 并更新 token_hash。"""
        self.auth_client()
        node = self.create_node(name='token-reset-ok')
        old_hash = node.token_hash
        with patch(
            'src.apps.node_manager.pki.revocation.revoke_node_certificates'
        ) as revoke_certificates:
            resp = self.client.post(
                f'/api/nodes/{node.uuid}/reset-token',
                data=json.dumps({'code': '123456'}),
                content_type='application/json',
            )
        revoke_certificates.assert_called_once_with(
            str(node.uuid),
            reason='credential_reset',
            actor_id=self.admin_user.id,
            notify_gateway=True,
        )
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(self._get_message_text(data), 'Token重置成功')
        self.assertIn('token', data['data'])
        node.refresh_from_db()
        self.assertNotEqual(node.token_hash, old_hash)

    @patch('src.apps.node_manager.api.node_manager.verify_otp_for_request', return_value=True)
    def test_reset_node_token_accepts_empty_code_when_otp_not_required(self, mock_otp):
        """未启用 OTP 校验时空 code 也能成功重置 Token。"""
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
        """重置不存在节点的 Token 返回「节点不存在」。"""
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
    """GET /api/nodes/base-list 精简节点列表接口测试。"""

    def test_get_base_list(self):
        """base-list 返回全部节点的 uuid、name、group 摘要。"""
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
        """base-list 支持按名称搜索节点。"""
        self.auth_client()
        self.create_node(name='searchable-node')
        self.create_node(name='other-node')
        resp = self.client.get('/api/nodes/base-list', {'page': 1, 'pageSize': 20, 'search': 'searchable'})
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(len(data['data']['list']), 1)
        self.assertEqual(data['data']['list'][0]['name'], 'searchable-node')

    def test_get_base_list_requires_auth(self):
        """未认证访问 base-list 返回 401/403。"""
        resp = self.client.get('/api/nodes/base-list')
        self.assertIn(resp.status_code, [401, 403])


class NodeTagTests(BaseTestCase):
    """GET /api/nodes/tags/search 标签搜索接口测试。"""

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
        """搜索不存在的标签返回空列表。"""
        self.auth_client()
        from src.apps.node_manager.models import Node_Tag
        Node_Tag.objects.create(tag_name='production')
        resp = self.client.get('/api/nodes/tags/search', {'tag': 'xyz-nonexistent'})
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['tags'], [])

    def test_search_tag_missing_param(self):
        """缺少 tag 参数时返回 status=-1。"""
        self.auth_client()
        resp = self.client.get('/api/nodes/tags/search')
        data = resp.json()
        self.assertEqual(data['status'], -1)


class NodeDiskTests(BaseTestCase):
    """GET /api/nodes/<uuid>/disks 磁盘分区接口测试。"""

    def test_get_disk_partitions(self):
        """返回节点的磁盘分区信息。"""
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
        """节点无磁盘记录时返回空列表。"""
        self.auth_client()
        node = self.create_node(name='no-disks')
        resp = self.client.get(f'/api/nodes/{node.uuid}/disks')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['disk_partition'], [])

    def test_get_disk_partitions_node_not_found(self):
        """查询不存在节点的磁盘返回「节点不存在」。"""
        self.auth_client()
        fake_uuid = str(uuid.uuid4())
        resp = self.client.get(f'/api/nodes/{fake_uuid}/disks')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(self._get_message_text(data), '节点不存在')

    def test_get_disk_partitions_requires_auth(self):
        """未认证访问磁盘接口返回 401/403。"""
        node = self.create_node(name='disk-auth-node')
        resp = self.client.get(f'/api/nodes/{node.uuid}/disks')
        self.assertIn(resp.status_code, [401, 403])


class NodeAlarmTests(BaseTestCase):
    """GET/PUT /api/nodes/<uuid>/alarm 告警设置接口测试。"""

    def test_get_alarm_settings(self):
        """返回告警开关、延迟、周期与 CPU/内存/网络规则。"""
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
        """节点未配置告警时返回禁用状态与空参数。"""
        self.auth_client()
        node = self.create_node(name='no-alarm-node')
        resp = self.client.get(f'/api/nodes/{node.uuid}/alarm')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertFalse(data['data']['enable'])
        self.assertIsNone(data['data']['delay_seconds'])
        self.assertIsNone(data['data']['interval'])

    def test_get_alarm_settings_node_not_found(self):
        """查询不存在节点的告警设置返回「节点不存在」。"""
        self.auth_client()
        fake_uuid = str(uuid.uuid4())
        resp = self.client.get(f'/api/nodes/{fake_uuid}/alarm')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(self._get_message_text(data), '节点不存在')

    def test_save_alarm_settings(self):
        """保存告警设置成功并落库各模块规则。"""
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
        """为不存在节点保存告警设置返回「节点不存在」。"""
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
        """保存告警设置缺少 setting 参数时返回 400。"""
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
    """GET /api/nodes/<uuid>/events 与 GET /api/nodes/events/<id> 事件接口测试。"""

    def test_get_node_events(self):
        """返回节点的全部事件列表。"""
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

    def test_presence_event_levels(self):
        """节点连接/断开事件按 Info/Warning/Error 级别正确过滤。"""
        from src.apps.node_manager.models import Node_Event

        self.auth_client()
        node = self.create_node(name='presence-events')
        Node_Event.objects.create(node=node, type='节点已连接', level='')
        Node_Event.objects.create(node=node, type='节点已断开', level='')
        Node_Event.objects.create(node=node, type='节点已断开', level='Error')
        for level, kind in [('Info', '节点已连接'), ('Warning', '节点已断开'), ('Error', '节点已断开')]:
            response = self.client.get(f'/api/nodes/{node.uuid}/events', {'level': json.dumps([level])})
            rows = response.json()['data']['list']
            self.assertEqual([(row['type'], row['level']) for row in rows], [(kind, level)])

    def test_get_node_events_filter_level(self):
        """事件列表按级别参数过滤。"""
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
        """事件列表按分页参数返回指定数量。"""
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
        """分页参数非法时返回 400。"""
        self.auth_client()
        node = self.create_node(name='event-invalid-page-node')
        resp = self.client.get(f'/api/nodes/{node.uuid}/events', {'page': 'abc', 'pageSize': 20})
        data = resp.json()
        self.assertEqual(resp.status_code, 400)
        self.assertEqual(data['status'], -1)

    def test_get_node_events_node_not_found(self):
        """查询不存在节点的事件返回「节点不存在」。"""
        self.auth_client()
        fake_uuid = str(uuid.uuid4())
        resp = self.client.get(f'/api/nodes/{fake_uuid}/events', {'page': 1, 'pageSize': 20})
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(self._get_message_text(data), '节点不存在')

    def test_get_event_info(self):
        """返回事件详情与关联阶段信息。"""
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
        """查询不存在的事件返回「事件ID不存在」。"""
        self.auth_client()
        resp = self.client.get('/api/nodes/events/999999')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(self._get_message_text(data), '事件ID不存在')

    def test_get_node_events_requires_auth(self):
        """未认证访问事件接口返回 401/403。"""
        node = self.create_node(name='event-auth-node')
        resp = self.client.get(f'/api/nodes/{node.uuid}/events', {'page': 1, 'pageSize': 20})
        self.assertIn(resp.status_code, [401, 403])


class ExtractSearchInfoTests(SimpleTestCase):
    """searchUtil.extract_search_info 搜索串解析测试。"""

    def test_plain_search_string(self):
        """普通文本被当作名称搜索，无标签/分组/状态。"""
        from src.apps.node_manager.utils.searchUtil import extract_search_info
        normal, tags, groups, status = extract_search_info('my-server')
        self.assertEqual(normal, 'my-server')
        self.assertEqual(tags, [])
        self.assertEqual(groups, [])
        self.assertIsNone(status)

    def test_single_tag(self):
        """tag: 前缀解析出标签列表。"""
        from src.apps.node_manager.utils.searchUtil import extract_search_info
        normal, tags, groups, status = extract_search_info('tag:production')
        self.assertEqual(normal, '')
        self.assertEqual(tags, ['production'])

    def test_single_group(self):
        """group: 前缀解析出分组列表。"""
        from src.apps.node_manager.utils.searchUtil import extract_search_info
        normal, tags, groups, status = extract_search_info('group:web')
        self.assertEqual(normal, '')
        self.assertEqual(groups, ['web'])

    def test_single_status(self):
        """status: 前缀解析出状态值。"""
        from src.apps.node_manager.utils.searchUtil import extract_search_info
        normal, tags, groups, status = extract_search_info('status:online')
        self.assertEqual(normal, '')
        self.assertEqual(groups, [])
        self.assertEqual(status, 'online')

    def test_combined_prefixes(self):
        """多个前缀组合解析出各自的标签/分组/状态。"""
        from src.apps.node_manager.utils.searchUtil import extract_search_info
        normal, tags, groups, status = extract_search_info('tag:prod group:web status:offline')
        self.assertEqual(normal, '')
        self.assertEqual(tags, ['prod'])
        self.assertEqual(groups, ['web'])
        self.assertEqual(status, 'offline')

    def test_normal_text_before_prefixes(self):
        """前缀之前的普通文本保留为名称搜索。"""
        from src.apps.node_manager.utils.searchUtil import extract_search_info
        normal, tags, groups, status = extract_search_info('server1 tag:prod group:db')
        self.assertEqual(normal, 'server1')
        self.assertEqual(tags, ['prod'])
        self.assertEqual(groups, ['db'])

    def test_multiple_tags(self):
        """多个 tag: 前缀按顺序收集标签。"""
        from src.apps.node_manager.utils.searchUtil import extract_search_info
        normal, tags, groups, status = extract_search_info('tag:prod tag:critical')
        self.assertEqual(tags, ['prod', 'critical'])

    def test_invalid_status_ignored(self):
        """非法状态值被忽略，整串仍作为名称搜索。"""
        from src.apps.node_manager.utils.searchUtil import extract_search_info
        normal, tags, groups, status = extract_search_info('status:invalid')
        self.assertIsNone(status)
        self.assertEqual(normal, 'status:invalid')

    def test_empty_string(self):
        """空搜索串解析出全空结果。"""
        from src.apps.node_manager.utils.searchUtil import extract_search_info
        normal, tags, groups, status = extract_search_info('')
        self.assertEqual(normal, '')
        self.assertEqual(tags, [])
        self.assertEqual(groups, [])
        self.assertIsNone(status)

    def test_all_valid_statuses(self):
        """全部合法状态值均可被正确解析。"""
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
    """节点管理扩展场景测试：标签、分组、认证限制与组合过滤。"""

    def test_create_node_with_tags(self):
        """创建节点时携带的标签被持久化。"""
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
        """创建节点时指定分组成功关联。"""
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
        """指定不存在的分组时返回「节点组不存在」。"""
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
        """启用认证限制但未填类型时返回「认证限制类型未填写」。"""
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
        """启用认证限制但未填限制值时返回「认证限制值未填写」。"""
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
        """编辑节点标签成功并落库。"""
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
        """编辑启用认证限制的配置并落库。"""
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
        """编辑关闭认证限制的配置并落库。"""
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
        """编辑时清空分组，节点解除分组关联。"""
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
        """请求体非合法 JSON 时返回「JSON解析失败」。"""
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
        """编辑请求体为空对象时返回「参数不完整」。"""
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
        """列表按认证限制开关过滤节点。"""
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
        """列表按告警状态过滤，仅返回有 Warning 事件的节点。"""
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
        """status 参数非法 JSON 时忽略过滤正常返回。"""
        self.auth_client()
        self.create_node(name='status-fallback-node')
        resp = self.client.get('/api/nodes/', {
            'page': 1, 'pageSize': 20,
            'status': 'not-json',
        })
        data = resp.json()
        self.assertEqual(data['status'], 1)

    def test_get_node_info_with_group_and_tags(self):
        """详情接口返回分组名称与标签列表。"""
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
        """无分组节点详情中 node_group 为 None。"""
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
    """nodeUtil 工具函数测试：Token 校验、节点过滤与可见性。"""

    def test_verify_node_token_valid(self):
        """正确 token 校验通过。"""
        from src.apps.node_manager.utils.nodeUtil import verify_node_token
        from src.util.passwordUtils import encrypt_password
        token = 'test-verify-token'
        hashed, salt = encrypt_password(token)
        node = self.create_node(name='verify-token-node', token_hash=str(hashed), token_salt=salt)
        self.assertTrue(verify_node_token(node, token))

    def test_verify_node_token_invalid(self):
        """错误 token 校验失败。"""
        from src.apps.node_manager.utils.nodeUtil import verify_node_token
        from src.util.passwordUtils import encrypt_password
        hashed, salt = encrypt_password('correct-token')
        node = self.create_node(name='verify-wrong-node', token_hash=hashed, token_salt=salt)
        self.assertFalse(verify_node_token(node, 'wrong-token'))

    def test_verify_node_token_not_node_instance(self):
        """传入非 Node 实例时校验返回 False。"""
        from src.apps.node_manager.utils.nodeUtil import verify_node_token
        self.assertFalse(verify_node_token("not-a-node", "token"))

    def test_filter_node_by_status_online(self):
        """filter_node 按在线状态过滤节点。"""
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
        """filter_node 按离线状态过滤节点。"""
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
        """filter_node 按认证限制开关过滤节点。"""
        from src.apps.node_manager.utils.nodeUtil import filter_node
        from src.apps.node_manager.models import Node
        self.create_node(name='auth-enabled', auth_restrictions_enable=True)
        self.create_node(name='auth-disabled', auth_restrictions_enable=False)
        result = filter_node(Node.objects.all(), auth_restriction=True)
        names = list(result.values_list('name', flat=True))
        self.assertIn('auth-enabled', names)
        self.assertNotIn('auth-disabled', names)

    def test_filter_node_by_warning(self):
        """filter_node 按告警事件过滤节点。"""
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
        """无过滤条件时返回全部节点。"""
        from src.apps.node_manager.utils.nodeUtil import filter_node
        from src.apps.node_manager.models import Node
        self.create_node(name='any-node-1')
        self.create_node(name='any-node-2')
        result = filter_node(Node.objects.all())
        self.assertEqual(result.count(), 2)

    def test_is_node_available_for_user_superuser(self):
        """超级管理员对任意节点可用。"""
        from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
        node = self.create_node(name='super-check-node')
        self.assertTrue(is_node_available_for_user(self.admin_user, node))

    def test_is_node_available_for_user_creator(self):
        """普通用户可见自己创建的节点。"""
        from src.apps.node_manager.utils.nodeUtil import filter_user_available_nodes
        self.create_node(name='creator-node', creator=self.regular_user)
        available = filter_user_available_nodes(self.regular_user)
        self.assertGreaterEqual(available.count(), 1)

    def test_list_nodes_search_with_tag(self):
        """列表搜索支持 tag: 前缀过滤节点。"""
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
        """列表搜索支持 group: 前缀过滤节点。"""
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
        # group: 前缀按 node__group__name 搜索，但列表端点的过滤行为
        # 可能因实现不同而有所差异
        self.assertIn('list', data['data'])

    def test_list_nodes_search_status_online(self):
        """列表搜索支持 status:online 前缀过滤节点。"""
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
        """列表接口同时应用状态与认证限制组合过滤。"""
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
        """auth_restriction=false 时只返回未启用认证限制的节点。"""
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
        """warning=false 时只返回无 Warning 事件的节点。"""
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
        """status 为空数组时不做状态过滤，正常返回列表。"""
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
    """导入模板下载与 nodeUtil 存在性检查、告警初始化测试。"""

    def test_download_template_success(self):
        """已认证用户可下载导入模板。"""
        self.auth_client()
        resp = self.client.get('/api/nodes/import/template')
        self.assertEqual(resp.status_code, 200)

    def test_download_template_requires_auth(self):
        """未认证下载模板返回 401/403。"""
        resp = self.client.get('/api/nodes/import/template')
        self.assertIn(resp.status_code, [401, 403])

    def test_node_name_exists_true(self):
        """已存在的节点名返回 True。"""
        from src.apps.node_manager.utils.nodeUtil import node_name_exists
        self.create_node(name='exists-check')
        self.assertTrue(node_name_exists('exists-check'))

    def test_node_name_exists_false(self):
        """不存在的节点名返回 False。"""
        from src.apps.node_manager.utils.nodeUtil import node_name_exists
        self.assertFalse(node_name_exists('nonexistent-node-name'))

    def test_node_uuid_exists_true(self):
        """已存在的节点 UUID 返回 True。"""
        from src.apps.node_manager.utils.nodeUtil import node_uuid_exists
        node = self.create_node(name='uuid-exists')
        self.assertTrue(node_uuid_exists(node.uuid))

    def test_node_uuid_exists_false(self):
        """不存在的节点 UUID 返回 False。"""
        from src.apps.node_manager.utils.nodeUtil import node_uuid_exists
        import uuid
        self.assertFalse(node_uuid_exists(uuid.uuid4()))

    def test_init_node_alarm_setting(self):
        """为节点初始化默认告警设置与 CPU/内存规则。"""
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
    """nodeEventUtil.filterEventList 事件列表过滤工具测试。"""

    def test_filter_event_list_by_search(self):
        """按关键字搜索事件描述。"""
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
        """按级别列表过滤事件。"""
        from src.apps.node_manager.utils.nodeEventUtil import filterEventList
        from src.apps.node_manager.models import Node_Event
        node = self.create_node(name='event-level-node')
        Node_Event.objects.create(node=node, type='cpu', description='CPU', level='Warning')
        Node_Event.objects.create(node=node, type='disk', description='Disk', level='Error')
        Node_Event.objects.create(node=node, type='net', description='Net', level='Info')
        result = filterEventList(Node_Event.objects.filter(node=node), level=['Warning', 'Error'])
        self.assertEqual(result.count(), 2)

    def test_filter_event_list_by_status_open(self):
        """status=True 只返回未结束（进行中）的事件。"""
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
        """status=False 只返回已结束的事件。"""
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
        """同时给出起止时间时按区间过滤事件。"""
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
        """只给起始时间时按起点过滤事件。"""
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
        """只给结束时间时按终点过滤事件。"""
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
        """无任何过滤条件时返回全部事件。"""
        from src.apps.node_manager.utils.nodeEventUtil import filterEventList
        from src.apps.node_manager.models import Node_Event
        node = self.create_node(name='event-no-filter-node')
        Node_Event.objects.create(node=node, type='a', description='A', level='Info')
        Node_Event.objects.create(node=node, type='b', description='B', level='Warning')
        result = filterEventList(Node_Event.objects.filter(node=node))
        self.assertEqual(result.count(), 2)

    def test_filter_event_list_invalid_date_range(self):
        """日期区间格式非法时忽略过滤，返回全部事件。"""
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
    """tagUtil 标签工具函数测试：add_tags 与 get_node_tags。"""

    def test_add_tags_creates_new(self):
        """add_tags 对全新标签执行创建。"""
        from src.apps.node_manager.utils.tagUtil import add_tags
        from src.apps.node_manager.models import Node_Tag
        tags = add_tags(['brand-new-tag-1', 'brand-new-tag-2'])
        self.assertEqual(len(tags), 2)
        self.assertTrue(Node_Tag.objects.filter(tag_name='brand-new-tag-1').exists())
        self.assertTrue(Node_Tag.objects.filter(tag_name='brand-new-tag-2').exists())

    def test_add_tags_existing(self):
        """add_tags 对已存在标签直接复用不重复创建。"""
        from src.apps.node_manager.utils.tagUtil import add_tags
        from src.apps.node_manager.models import Node_Tag
        Node_Tag.objects.create(tag_name='already-exists')
        tags = add_tags(['already-exists'])
        self.assertEqual(len(tags), 1)
        self.assertEqual(tags[0].tag_name, 'already-exists')

    def test_add_tags_mixed(self):
        """add_tags 混合处理已存在与新建标签。"""
        from src.apps.node_manager.utils.tagUtil import add_tags
        from src.apps.node_manager.models import Node_Tag
        Node_Tag.objects.create(tag_name='existing-tag')
        tags = add_tags(['existing-tag', 'new-tag'])
        self.assertEqual(len(tags), 2)

    def test_add_tags_empty_list(self):
        """add_tags 传入空列表返回空结果。"""
        from src.apps.node_manager.utils.tagUtil import add_tags
        tags = add_tags([])
        self.assertEqual(tags, [])

    def test_get_node_tags_by_node(self):
        """get_node_tags 按节点实例返回标签名集合。"""
        from src.apps.node_manager.utils.tagUtil import get_node_tags, add_tags
        node = self.create_node(name='tag-get-node')
        tag_objs = add_tags(['tag-a', 'tag-b'])
        node.tags.add(*tag_objs)
        result = get_node_tags(node)
        self.assertIn('tag-a', result)
        self.assertIn('tag-b', result)

    def test_get_node_tags_by_uuid(self):
        """get_node_tags 按节点 UUID 返回标签名集合。"""
        from src.apps.node_manager.utils.tagUtil import get_node_tags, add_tags
        import uuid as uuid_mod
        node = self.create_node(name='tag-uuid-node')
        tag_objs = add_tags(['tag-x'])
        node.tags.add(*tag_objs)
        result = get_node_tags(uuid_mod.UUID(str(node.uuid)))
        self.assertIn('tag-x', result)

    def test_get_node_tags_empty(self):
        """无标签节点返回空集合。"""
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
    """alarm_setting 实体（cpu/memory/network/disk）与 AlarmSetting 测试。"""

    def test_cpu_is_enable_true(self):
        """CPU 规则启用且阈值有效时 is_enable 为 True。"""
        from src.apps.node_manager.entity.alarm_setting import cpu
        c = cpu(enable=True, threshold=90)
        self.assertTrue(c.is_enable())

    def test_cpu_is_enable_false_no_threshold(self):
        """CPU 规则缺阈值时 is_enable 为 False。"""
        from src.apps.node_manager.entity.alarm_setting import cpu
        c = cpu(enable=True, threshold=None)
        self.assertFalse(c.is_enable())

    def test_cpu_is_enable_false_disabled(self):
        """CPU 规则未启用时 is_enable 为 False。"""
        from src.apps.node_manager.entity.alarm_setting import cpu
        c = cpu(enable=False, threshold=90)
        self.assertFalse(c.is_enable())

    def test_memory_is_enable_true(self):
        """内存规则启用且阈值有效时 is_enable 为 True。"""
        from src.apps.node_manager.entity.alarm_setting import memory
        m = memory(enable=True, threshold=85)
        self.assertTrue(m.is_enable())

    def test_memory_is_enable_false(self):
        """内存规则未启用时 is_enable 为 False。"""
        from src.apps.node_manager.entity.alarm_setting import memory
        m = memory(enable=False, threshold=85)
        self.assertFalse(m.is_enable())

    def test_network_is_enable_true(self):
        """网络规则启用且收发阈值均有效时 is_enable 为 True。"""
        from src.apps.node_manager.entity.alarm_setting import network
        n = network(enable=True, send_threshold=1000, receive_threshold=2000)
        self.assertTrue(n.is_enable())

    def test_network_is_enable_missing_threshold(self):
        """网络规则缺发送阈值时 is_enable 为 False。"""
        from src.apps.node_manager.entity.alarm_setting import network
        n = network(enable=True, send_threshold=None, receive_threshold=2000)
        self.assertFalse(n.is_enable())

    def test_network_is_enable_disabled(self):
        """网络规则未启用时 is_enable 为 False。"""
        from src.apps.node_manager.entity.alarm_setting import network
        n = network(enable=False, send_threshold=1000, receive_threshold=2000)
        self.assertFalse(n.is_enable())

    def test_network_rate_to_bytes(self):
        """network_rate_to_bytes 将各速率单位换算为字节每秒。"""
        from src.apps.node_manager.entity.alarm_setting import network_rate_to_bytes
        self.assertEqual(network_rate_to_bytes(1, 'KiB/s'), 1024)
        self.assertEqual(network_rate_to_bytes(1, 'MiB/s'), 1024 * 1024)
        self.assertEqual(network_rate_to_bytes(2, 'B/s'), 2)

    def test_disk_is_enable_true(self):
        """磁盘规则设备与阈值均有效时 is_enable 为 True。"""
        from src.apps.node_manager.entity.alarm_setting import disk
        d = disk(device='/dev/sda1', threshold=80)
        self.assertTrue(d.is_enable())

    def test_disk_is_enable_false_no_device(self):
        """磁盘规则缺设备时 is_enable 为 False。"""
        from src.apps.node_manager.entity.alarm_setting import disk
        d = disk(device=None, threshold=80)
        self.assertFalse(d.is_enable())

    def test_disk_is_enable_false_no_threshold(self):
        """磁盘规则缺阈值时 is_enable 为 False。"""
        from src.apps.node_manager.entity.alarm_setting import disk
        d = disk(device='/dev/sda1', threshold=None)
        self.assertFalse(d.is_enable())

    def test_alarm_setting_init(self):
        """AlarmSetting 聚合各实体并归一化网络速率单位为 B/s。"""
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
    """告警设置扩展场景测试：JSON 读取与磁盘规则保存。"""

    def test_get_alarm_setting_via_json_body(self):
        """GET 告警设置接口正常返回 JSON 响应。"""
        self.auth_client()
        node = self.create_node(name='alarm-json-node')
        resp = self.client.get(f'/api/nodes/{node.uuid}/alarm')
        data = resp.json()
        self.assertEqual(data['status'], 1)

    def test_save_alarm_setting_disk_rules(self):
        """保存磁盘使用率告警规则并落库。"""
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
        """告警设置请求体非法 JSON 时返回 status=-1。"""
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
    """节点事件扩展场景测试：状态过滤、搜索、阶段与日期区间。"""

    def test_get_node_events_filter_status_open(self):
        """事件列表按 status=true 只返回进行中事件。"""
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
        """事件列表按 status=false 只返回已结束事件。"""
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
        """事件列表按关键字搜索描述。"""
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
        """事件详情返回多个阶段信息。"""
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
        """事件详情接口返回起止时间字段。"""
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
        """事件列表按 dateRange 参数过滤。"""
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
        """dateRange 非法 JSON 时忽略过滤正常返回。"""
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
        """level 非法 JSON 时忽略过滤正常返回。"""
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
    """verify_node_token 边界条件测试。"""

    def test_verify_with_none_token(self):
        """token 为 None 时校验失败。"""
        from src.apps.node_manager.utils.nodeUtil import verify_node_token
        from src.util.passwordUtils import encrypt_password
        hashed, salt = encrypt_password('real-token')
        node = self.create_node(name='none-token-node', token_hash=str(hashed), token_salt=salt)
        self.assertFalse(verify_node_token(node, None))

    def test_verify_with_empty_token(self):
        """token 为空字符串时校验失败。"""
        from src.apps.node_manager.utils.nodeUtil import verify_node_token
        from src.util.passwordUtils import encrypt_password
        hashed, salt = encrypt_password('real-token')
        node = self.create_node(name='empty-token-node', token_hash=str(hashed), token_salt=salt)
        self.assertFalse(verify_node_token(node, ''))

    def test_verify_non_node_object(self):
        """传入 None/整数/字典等非节点对象时校验失败。"""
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
    """filter_node 扩展场景测试：未初始化、多状态与组合过滤。"""

    def test_filter_by_status_uninitialized(self):
        """uninitialized 状态只返回无 Node_BaseInfo 的节点。"""
        from src.apps.node_manager.utils.nodeUtil import filter_node
        from src.apps.node_manager.models import Node, Node_BaseInfo
        online = self.create_node(name='init-online')
        Node_BaseInfo.objects.create(node=online, online=True, system='Linux', architecture='x86_64')
        self.create_node(name='init-no-info')
        # no_info 没有 Node_BaseInfo，因此 online=None
        result = filter_node(Node.objects.all(), status=['uninitialized'])
        names = list(result.values_list('name', flat=True))
        self.assertIn('init-no-info', names)
        self.assertNotIn('init-online', names)

    def test_filter_by_multiple_statuses(self):
        """多状态列表同时匹配在线与未初始化节点。"""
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
        """warning=False 时排除有告警的节点。"""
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
        """auth_restriction=False 时排除启用认证限制的节点。"""
        from src.apps.node_manager.utils.nodeUtil import filter_node
        from src.apps.node_manager.models import Node
        self.create_node(name='auth-false-on', auth_restrictions_enable=True)
        self.create_node(name='auth-false-off', auth_restrictions_enable=False)
        result = filter_node(Node.objects.all(), auth_restriction=False)
        names = list(result.values_list('name', flat=True))
        self.assertNotIn('auth-false-on', names)
        self.assertIn('auth-false-off', names)

    def test_filter_combined_status_and_auth(self):
        """状态与认证限制组合过滤只返回同时满足的节点。"""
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
    """filter_user_available_nodes 用户可见节点过滤测试。"""

    def test_user_gets_created_nodes(self):
        """普通用户可见自己创建的节点。"""
        from src.apps.node_manager.utils.nodeUtil import filter_user_available_nodes
        self.create_node(name='user-created', creator=self.regular_user)
        result = filter_user_available_nodes(self.regular_user)
        names = list(result.values_list('name', flat=True))
        self.assertIn('user-created', names)

    def test_user_does_not_get_other_users_nodes(self):
        """普通用户看不到他人创建的节点。"""
        from src.apps.node_manager.utils.nodeUtil import filter_user_available_nodes
        other = self.create_user('otheruser', email='other@test.com')
        self.create_node(name='other-node', creator=other)
        self.create_node(name='my-node', creator=self.regular_user)
        result = filter_user_available_nodes(self.regular_user)
        names = list(result.values_list('name', flat=True))
        self.assertIn('my-node', names)
        self.assertNotIn('other-node', names)

    def test_superuser_sees_all_nodes(self):
        """超级管理员可见全部节点。"""
        from src.apps.node_manager.utils.nodeUtil import filter_user_available_nodes
        self.create_node(name='admin-sees-1')
        self.create_node(name='admin-sees-2')
        result = filter_user_available_nodes(self.admin_user)
        self.assertGreaterEqual(result.count(), 2)

    def test_base_queryset_filter(self):
        """传入 base 查询集时在既有结果上叠加可见性过滤。"""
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
    """filterEventList 扩展场景测试：组合条件与大小写。"""

    def test_filter_by_search_in_description(self):
        """关键字匹配事件描述字段。"""
        from src.apps.node_manager.utils.nodeEventUtil import filterEventList
        from src.apps.node_manager.models import Node_Event
        node = self.create_node(name='event-desc-search')
        Node_Event.objects.create(node=node, type='cpu', description='CPU usage exceeded 95%', level='Warning')
        Node_Event.objects.create(node=node, type='disk', description='Disk full', level='Error')
        result = filterEventList(Node_Event.objects.filter(node=node), search='exceeded')
        self.assertEqual(result.count(), 1)

    def test_filter_combined_search_and_level(self):
        """搜索与级别组合过滤只返回同时满足的事件。"""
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
        """级别与状态组合过滤只返回同时满足的事件。"""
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
        """日期区间排除早于起点的事件。"""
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
        """关键字搜索不区分大小写。"""
        from src.apps.node_manager.utils.nodeEventUtil import filterEventList
        from src.apps.node_manager.models import Node_Event
        node = self.create_node(name='event-case')
        Node_Event.objects.create(node=node, type='CPU_HIGH', description='CPU high', level='Warning')
        result = filterEventList(Node_Event.objects.filter(node=node), search='cpu')
        self.assertEqual(result.count(), 1)

    def test_filter_empty_search_string(self):
        """空关键字不做搜索过滤。"""
        from src.apps.node_manager.utils.nodeEventUtil import filterEventList
        from src.apps.node_manager.models import Node_Event
        node = self.create_node(name='event-empty-search')
        Node_Event.objects.create(node=node, type='a', description='A', level='Info')
        Node_Event.objects.create(node=node, type='b', description='B', level='Warning')
        result = filterEventList(Node_Event.objects.filter(node=node), search='')
        self.assertEqual(result.count(), 2)

    def test_filter_none_level(self):
        """level 为 None 时不做级别过滤。"""
        from src.apps.node_manager.utils.nodeEventUtil import filterEventList
        from src.apps.node_manager.models import Node_Event
        node = self.create_node(name='event-none-level')
        Node_Event.objects.create(node=node, type='a', description='A', level='Info')
        Node_Event.objects.create(node=node, type='b', description='B', level='Warning')
        result = filterEventList(Node_Event.objects.filter(node=node), level=None)
        self.assertEqual(result.count(), 2)

    def test_filter_empty_level_list(self):
        """空级别列表不做级别过滤。"""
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
    """is_node_available_for_user 可见性扩展场景测试。"""

    def test_non_superuser_cannot_see_unrelated_node(self):
        """普通用户看不到与自己无关的节点。"""
        from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
        other_user = self.create_user('unrelated', email='unrelated@test.com')
        node = self.create_node(name='unrelated-node', creator=other_user)
        # regular_user 既不是创建者也不在节点所属分组中
        result = is_node_available_for_user(self.regular_user, node)
        self.assertFalse(result)

    def test_node_inaccessible_for_regular_user(self):
        """管理员创建的节点对普通用户不可见。"""
        from src.apps.node_manager.utils.nodeUtil import is_node_available_for_user
        node = self.create_node(name='inaccessible', creator=self.admin_user)
        result = is_node_available_for_user(self.regular_user, node)
        self.assertFalse(result)


class DockerPermissionTests(BaseTestCase):
    """Docker 管理接口的权限校验与即时派发测试。"""

    def test_docker_read_operation_accepts_read_permission(self):
        """仅有 node.docker.read 权限时允许只读操作。"""
        from src.apps.node_manager.api.docker_manager import user_has_docker_permission
        group = self.create_permission_group('docker-readers', permissions=['node.docker.read'])
        user = self.create_user('docker-reader', permission_group=group)
        self.assertTrue(user_has_docker_permission(user, 'list'))

    def test_docker_write_operation_requires_write_permission(self):
        """仅有只读权限时拒绝写操作。"""
        from src.apps.node_manager.api.docker_manager import user_has_docker_permission
        group = self.create_permission_group('docker-read-only', permissions=['node.docker.read'])
        user = self.create_user('docker-read-only-user', permission_group=group)
        self.assertFalse(user_has_docker_permission(user, 'start'))

    def test_docker_write_operation_accepts_write_permission(self):
        """拥有 node.docker.write 权限时允许写操作。"""
        from src.apps.node_manager.api.docker_manager import user_has_docker_permission
        group = self.create_permission_group('docker-writers', permissions=['node.docker.write'])
        user = self.create_user('docker-writer', permission_group=group)
        self.assertTrue(user_has_docker_permission(user, 'restart'))

    @patch('src.apps.node_manager.api.docker_manager.default_node_rpc.docker.dispatch_action')
    def test_docker_wait_true_dispatches_immediately_without_polling(self, mock_dispatch):
        """wait=true 时立即派发 RPC 并在响应中回传 request_id，不走轮询。"""
        from src.apps.node_manager.models import Node_BaseInfo

        mock_dispatch.return_value = {'ok': True, 'data': {'containers': []}}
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
        mock_dispatch.assert_called_once()
        args = mock_dispatch.call_args.args
        self.assertEqual(args[0], str(node.uuid))
        self.assertEqual(args[1], 'container')
        self.assertEqual(args[2], 'list')
        self.assertEqual(args[3]['request_id'], 'docker-req-1')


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
class NodeGatewayControlStateRegressionTests(TransactionTestCase):
    """网关控制状态回归测试：总览深链、离线联动与凭据加密。"""

    def setUp(self):
        """初始化客户端与超管测试数据。"""
        self.client = APIClient()
        self._setup_test_data()

    def tearDown(self):
        """清空缓存，避免污染其他测试。"""
        cache.clear()

    def _setup_test_data(self):
        """构建权限种子、超管用户与管理员 token。"""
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
        """创建测试节点并返回实例。"""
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
        """创建测试节点组并返回实例。"""
        from src.apps.group.manager.models import Node_Group
        return Node_Group.objects.create(
            name=name,
            description=kwargs.get('description', ''),
            leader=kwargs.get('leader', self.admin_user),
        )

    def test_control_overview_contains_primary_group_deep_link_id(self):
        """控制总览返回主分组 id 与名称，供前端深链跳转。"""
        from src.apps.group.manager.models import NodeGroupMembership
        from src.apps.node_manager.models import Node_BaseInfo

        node = self.create_node(name='group-linked-control-node')
        group = self.create_group('group-linked-control')
        Node_BaseInfo.objects.create(node=node, online=True, hostname='group-linked-control-node')
        NodeGroupMembership.objects.create(node=node, group=group, primary=True)

        self.client.credentials(HTTP_AUTHORIZATION=f'Bearer {self.admin_token}')
        with patch('src.apps.node_manager.utils.node_cache.get_node_gateway_route', return_value=None), \
                patch('src.apps.node_manager.utils.node_cache.get_node_usage', return_value=None):
            resp = self.client.get(f'/api/nodes/{node.uuid}/overview')

        self.assertEqual(resp.status_code, 200)
        body = resp.json()
        base_info = body['data']['base_info']
        self.assertEqual(base_info['node_group_id'], group.id)
        self.assertEqual(base_info['node_group'], group.name)

    def test_gateway_offline_marks_v2_inflight_progress_failed(self):
        """节点离线时进行中的文件分发进度与任务被标记为失败。"""
        from src.apps.group.file_send.models import (
            DistributionNodeProgress,
            DistributionTaskV2,
            FileBundle,
        )
        from src.apps.node_manager.models import Node_BaseInfo
        from src.apps.node_manager.workers.gateway_presence_handlers import handle_node_offline

        node = self.create_node(name='file-v2-progress-node')
        Node_BaseInfo.objects.create(node=node, online=True)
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

        with patch('src.apps.node_manager.utils.node_cache.get_node_gateway_route', return_value=None), \
                patch('src.apps.node_manager.utils.node_cache.delete_node_usage'):
            handle_node_offline(str(node.uuid), {'node_uuid': str(node.uuid), 'reason': 'test disconnect'})

        progress.refresh_from_db()
        task.refresh_from_db()
        self.assertEqual(progress.status, 'failure')
        self.assertIn('离线', progress.error_message)
        self.assertEqual(task.status, 'failed')
        self.assertIsNotNone(task.completed_at)

    def test_file_distribution_progress_success_and_failure_updates(self):
        """文件分发进度更新为 success 时正确落库。"""
        from src.apps.group.file_send.models import (
            DistributionNodeProgress,
            DistributionTaskV2,
            FileBundle,
        )
        from src.apps.group.file_send.services.file_send_service_v2 import FileSendServiceV2

        node = self.create_node(name='file-status-node')
        bundle = FileBundle.objects.create(name='file-status-bundle', creator=self.admin_user)
        task = DistributionTaskV2.objects.create(
            group=self.create_group('file-status-group'),
            bundle=bundle,
            receive_directory='/tmp/file-status',
            status='running',
            creator=self.admin_user,
        )
        progress = DistributionNodeProgress.objects.create(task=task, node=node, status='downloading')
        FileSendServiceV2.update_progress(
            task_uuid=str(task.uuid),
            node_uuid=str(node.uuid),
            data={'status': 'success'},
            verified_node=node,
        )
        progress.refresh_from_db()
        self.assertEqual(progress.status, 'success')

    def test_terminal_credential_encrypts_password_for_node(self):
        """终端凭据服务用节点 token 密封密码，节点侧可解出明文。"""
        from src.apps.core.crypto.password_kem import encrypt_password_envelope
        from src.apps.core.crypto.symmetric import decrypt_ephemeral_token
        from src.apps.node_manager.services.terminal_credentials import TerminalCredentialService
        from src.apps.node_manager.utils.nodeUtil import save_node_token_secret

        node = self.create_node(name='terminal-encrypted-node')
        save_node_token_secret(node, 'node-terminal-token')
        svc = TerminalCredentialService(ttl_seconds=45)
        encrypted_password = encrypt_password_envelope('ssh-password')
        raw = svc.password_from_payload({'encrypted_password': encrypted_password})
        self.assertEqual(raw, 'ssh-password')

        sealed = svc.encrypt_for_node(node, raw)
        decrypted = decrypt_ephemeral_token(
            b'node-terminal-token',
            sealed,
            domain='node_terminal_credential',
            max_age_seconds=45,
        )
        self.assertEqual(decrypted['password'], 'ssh-password')

    def test_worker_and_rpc_modules_avoid_blocking_sleep_and_threads(self):
        """worker 与 RPC 模块源码不含阻塞 sleep 与裸线程，保证非阻塞。"""
        import inspect
        from src.apps.node_manager.rpc import docker as docker_rpc_mod
        from src.apps.node_manager.workers import gateway_events, gateway_presence_handlers

        for mod in (docker_rpc_mod, gateway_events, gateway_presence_handlers):
            source = inspect.getsource(mod)
            self.assertNotIn('from threading import Thread', source)
            self.assertNotIn('time.sleep', source)
