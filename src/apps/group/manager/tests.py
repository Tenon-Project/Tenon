from src.util.jwtUtils import generate_access_token
from unittest.mock import patch
from django.test import override_settings
from src.tests.base import BaseTestCase
from src.tests.security.fixtures import sync_group_access_grants
from src.apps.group.manager.models import (
    ClusterFederation,
    FederationMember,
    GroupAccessPolicy,
    Node_Group,
    Group_User_Permission,
    NodeGroupMembership,
    NodeGroupResolution,
    NodeGroupRule,
)


def _reset_groups_for_test():
    """清空集群相关数据，保证各测试用例相互隔离。"""
    from src.apps.node_manager.models import Node
    Node.objects.update(group=None)
    FederationMember.objects.all().delete()
    ClusterFederation.objects.all().delete()
    NodeGroupResolution.objects.all().delete()
    NodeGroupRule.objects.all().delete()
    NodeGroupMembership.objects.all().delete()
    GroupAccessPolicy.objects.all().delete()
    Node_Group.objects.all().delete()


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
)
class GroupTests(BaseTestCase):
    """集群（节点组）API 行为测试：列表/创建/编辑/删除与对象级权限。"""

    def setUp(self):
        """每个用例前重置集群数据，保证相互隔离。"""
        super().setUp()
        _reset_groups_for_test()

    def test_list_groups_empty(self):
        """未创建任何集群时列表接口返回空列表。"""
        self.auth_client()
        resp = self.client.get('/api/groups/?page=1&pageSize=20')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['list'], [])

    def test_workspace_overview_aggregates_live_cluster_facts(self):
        """工作区总览聚合实时集群事实：节点数、在线数、GPU、磁盘与告警。"""
        from django.core.cache import cache
        from src.apps.node_manager.models import Node_BaseInfo
        from src.util.cache_keys import CACHE_KEY_NODE_USAGE

        group = self.create_group('overview-production', leader=self.admin_user)
        online_node = self.create_node('overview-online')
        offline_node = self.create_node('overview-offline')
        NodeGroupMembership.objects.create(group=group, node=online_node, primary=True)
        NodeGroupMembership.objects.create(group=group, node=offline_node)
        Node_BaseInfo.objects.create(node=online_node, online=True, memory_total=1024, hostname='online-host')
        Node_BaseInfo.objects.create(node=offline_node, online=False, memory_total=1024, hostname='offline-host')
        self.create_node_event(online_node, level='Warning', description='CPU pressure')
        cache.set(f'{CACHE_KEY_NODE_USAGE}_{online_node.uuid}', {
            'timestamp': '2026-08-13T08:30:00+08:00',
            'cpu_usage': 72.5,
            'memory_used': 61.2,
            'disk_space': [{'total': 100, 'used': 70}],
            'accelerators': [{'type': 'gpu', 'usage': 65}],
        })
        self.auth_client()

        response = self.client.get('/api/groups/overview')

        self.assertEqual(response.status_code, 200)
        payload = response.json()['data']
        self.assertEqual(payload['summary']['group_count'], 1)
        self.assertEqual(payload['summary']['node_count'], 2)
        self.assertEqual(payload['summary']['online_node_count'], 1)
        self.assertEqual(payload['summary']['gpu_total'], 1)
        self.assertEqual(payload['summary']['gpu_busy'], 1)
        self.assertEqual(payload['clusters'][0]['health'], 'warning')
        self.assertEqual(payload['clusters'][0]['warning_count'], 1)
        self.assertEqual(payload['clusters'][0]['disk_usage'], 70.0)
        self.assertIn('offline', {item['kind'] for item in payload['attention']})
        self.assertIn('alarm', {item['kind'] for item in payload['attention']})

    def test_workspace_overview_respects_group_object_scope(self):
        """工作区总览只返回对象权限范围内的集群。"""
        visible = self.create_group('visible-workspace-group', leader=self.admin_user)
        hidden = self.create_group('hidden-workspace-group', leader=self.admin_user)
        role = self.create_role('workspace-overview-reader', permissions=['cluster.group.read'])
        reader = self.create_user('workspace-overview-reader', role=role)
        GroupAccessPolicy.objects.create(group=visible, user=reader)
        sync_group_access_grants()
        self.create_node('visible-workspace-node')
        self.create_node('hidden-workspace-node')
        self.auth_client(generate_access_token(reader.id, reader.userName))

        response = self.client.get('/api/groups/overview')

        self.assertEqual(response.status_code, 200)
        names = [cluster['group_name'] for cluster in response.json()['data']['clusters']]
        self.assertEqual(names, ['visible-workspace-group'])
        self.assertNotIn(hidden.name, names)

    def test_list_groups(self):
        """集群列表返回全部已创建的集群。"""
        self.create_group('group-a', leader=self.admin_user)
        self.create_group('group-b', leader=self.regular_user)
        self.auth_client()
        resp = self.client.get('/api/groups/?page=1&pageSize=20')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(len(data['data']['list']), 2)
        names = [g['group_name'] for g in data['data']['list']]
        self.assertIn('group-a', names)
        self.assertIn('group-b', names)

    def test_list_groups_pagination(self):
        """集群列表按分页参数返回首页数据与总页数。"""
        for i in range(25):
            self.create_group(f'page-group-{i}', leader=self.admin_user)
        self.auth_client()
        resp = self.client.get('/api/groups/?page=1&pageSize=20')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(len(data['data']['list']), 20)
        self.assertEqual(data['data']['maxPage'], 2)

    def test_list_groups_rejects_invalid_pagination(self):
        """分页参数非法时返回 400。"""
        self.auth_client()
        resp = self.client.get('/api/groups/?page=abc&pageSize=20')
        data = resp.json()

        self.assertEqual(resp.status_code, 400)
        self.assertEqual(data['status'], -1)

    def test_list_groups_search(self):
        """集群列表支持按名称搜索过滤。"""
        self.create_group('alpha-team', leader=self.admin_user)
        self.create_group('beta-team', leader=self.admin_user)
        self.create_group('alpha-project', leader=self.admin_user)
        self.auth_client()
        resp = self.client.get('/api/groups/?page=1&pageSize=20&search=alpha')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(len(data['data']['list']), 2)
        names = [g['group_name'] for g in data['data']['list']]
        self.assertIn('alpha-team', names)
        self.assertIn('alpha-project', names)
        self.assertNotIn('beta-team', names)

    def test_list_groups_unauthenticated(self):
        """未认证访问集群列表返回 401/403。"""
        resp = self.client.get('/api/groups/?page=1&pageSize=20')
        self.assertIn(resp.status_code, [401, 403])

    def test_read_only_user_lists_only_groups_allowed_by_object_policy(self):
        """只读用户仅能列出对象策略授权的集群。"""
        visible = self.create_group('visible-read-group', leader=self.admin_user)
        self.create_group('hidden-read-group', leader=self.admin_user)
        role = self.create_role('cluster-reader', permissions=['cluster.group.read'])
        reader = self.create_user('cluster-reader', role=role)
        GroupAccessPolicy.objects.create(group=visible, user=reader)
        sync_group_access_grants()
        self.auth_client(generate_access_token(reader.id, reader.userName))

        resp = self.client.get('/api/groups/?page=1&pageSize=20')

        self.assertEqual(resp.status_code, 200)
        self.assertEqual(
            [item['group_name'] for item in resp.json()['data']['list']],
            ['visible-read-group'],
        )

    def test_read_only_user_cannot_open_group_outside_object_policy(self):
        """只读用户访问对象策略之外的集群详情返回 403。"""
        visible = self.create_group('visible-detail-group', leader=self.admin_user)
        hidden = self.create_group('hidden-detail-group', leader=self.admin_user)
        role = self.create_role('cluster-detail-reader', permissions=['cluster.group.read'])
        reader = self.create_user('cluster-detail-reader', role=role)
        GroupAccessPolicy.objects.create(group=visible, user=reader)
        sync_group_access_grants()
        self.auth_client(generate_access_token(reader.id, reader.userName))

        visible_response = self.client.get(f'/api/groups/{visible.id}')
        hidden_response = self.client.get(f'/api/groups/{hidden.id}')

        self.assertEqual(visible_response.status_code, 200)
        self.assertEqual(hidden_response.status_code, 403)

    def test_object_policy_does_not_replace_the_group_read_capability_gate(self):
        """对象策略不替代能力权限门：无 cluster.group.read 的用户仍返回 403。"""
        visible = self.create_group('policy-only-group', leader=self.admin_user)
        role = self.create_role('no-cluster-read')
        user = self.create_user('policy-without-capability', role=role)
        GroupAccessPolicy.objects.create(group=visible, user=user)
        self.auth_client(generate_access_token(user.id, user.userName))

        resp = self.client.get('/api/groups/?page=1&pageSize=20')

        self.assertEqual(resp.status_code, 403)

    def test_create_group(self):
        """创建集群成功并写入数据库记录。"""
        self.auth_client()
        payload = {
            'group_name': 'test-group',
            'group_desc': 'A test group',
            'group_leader': self.admin_user.id,
            'group_nodes': [],
            'rules': [],
        }
        resp = self.client.post('/api/groups/', payload, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(self._get_message_text(data), '创建集群成功')
        self.assertTrue(Node_Group.objects.filter(name='test-group').exists())

    def test_create_group_missing_name(self):
        """缺少集群名称时返回参数不完整。"""
        self.auth_client()
        payload = {
            'group_name': '',
            'group_leader': self.admin_user.id,
            'group_nodes': [],
            'rules': [],
        }
        resp = self.client.post('/api/groups/', payload, format='json')
        self.assertEqual(resp.status_code, 400)
        data = resp.json()
        self.assertEqual(data['status'], -1)
        self.assertEqual(self._get_message_text(data), '参数不完整')
        self.assertFalse(Node_Group.objects.filter(name='').exists())

    def test_create_group_missing_leader(self):
        """缺少负责人时返回参数不完整。"""
        self.auth_client()
        payload = {
            'group_name': 'no-leader-group',
            'group_nodes': [],
            'rules': [],
        }
        resp = self.client.post('/api/groups/', payload, format='json')
        self.assertEqual(resp.status_code, 400)
        data = resp.json()
        self.assertEqual(data['status'], -1)
        self.assertEqual(self._get_message_text(data), '参数不完整')
        self.assertFalse(Node_Group.objects.filter(name='no-leader-group').exists())

    def test_create_group_duplicate_name(self):
        """集群名称重复时返回 409 与冲突码。"""
        self.create_group('dup-group', leader=self.admin_user)
        self.auth_client()
        payload = {
            'group_name': 'dup-group',
            'group_leader': self.admin_user.id,
            'group_nodes': [],
            'rules': [],
        }
        resp = self.client.post('/api/groups/', payload, format='json')
        self.assertEqual(resp.status_code, 409)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'GROUP_NAME_CONFLICT')
        self.assertEqual(self._get_message_text(data), '集群已存在')

    def test_create_group_invalid_leader(self):
        """负责人不存在时返回错误码。"""
        self.auth_client()
        payload = {
            'group_name': 'bad-leader-group',
            'group_leader': 99999,
            'group_nodes': [],
            'rules': [],
        }
        resp = self.client.post('/api/groups/', payload, format='json')
        self.assertEqual(resp.status_code, 400)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'GROUP_LEADER_NOT_FOUND')
        self.assertEqual(self._get_message_text(data), '负责人不存在')

    def test_create_group_with_nodes(self):
        """创建集群携带节点时写入节点成员关系。"""
        node1 = self.create_node(name='node-x')
        node2 = self.create_node(name='node-y')
        self.auth_client()
        payload = {
            'group_name': 'node-group',
            'group_desc': 'Group with nodes',
            'group_leader': self.admin_user.id,
            'group_nodes': [node1.uuid, node2.uuid],
            'rules': [],
        }
        resp = self.client.post('/api/groups/', payload, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        group = Node_Group.objects.get(name='node-group')
        self.assertEqual(NodeGroupMembership.objects.filter(group=group).count(), 2)

    def test_create_group_with_nonexistent_node(self):
        """创建集群携带不存在节点时整体失败并回滚。"""
        import uuid
        node1 = self.create_node(name='node-valid')
        self.auth_client()
        payload = {
            'group_name': 'partial-node-group',
            'group_leader': self.admin_user.id,
            'group_nodes': [str(node1.uuid), str(uuid.uuid4())],
            'rules': [],
        }
        resp = self.client.post('/api/groups/', payload, format='json')
        self.assertEqual(resp.status_code, 400)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'GROUP_NODE_NOT_FOUND')
        self.assertFalse(Node_Group.objects.filter(name='partial-node-group').exists())

    def test_create_group_with_rules(self):
        """创建集群携带规则时写入使用权限规则并正确映射星期与时间。"""
        node = self.create_node(name='rule-node')
        self.auth_client()
        payload = {
            'group_name': 'rule-group',
            'group_leader': self.admin_user.id,
            'group_nodes': [str(node.uuid)],
            'rules': [
                {
                    'week': ['monday', 'tuesday', 'wednesday'],
                    'start_time': '09:00',
                    'end_time': '18:00',
                    'users': [self.admin_user.id],
                }
            ],
        }
        resp = self.client.post('/api/groups/', payload, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        group = Node_Group.objects.get(name='rule-group')
        self.assertEqual(group.user_permission.count(), 1)
        rule = group.user_permission.first()
        self.assertTrue(rule.monday)
        self.assertTrue(rule.tuesday)
        self.assertTrue(rule.wednesday)
        self.assertFalse(rule.thursday)
        self.assertEqual(str(rule.start_time), '09:00:00')
        self.assertEqual(str(rule.end_time), '18:00:00')

    def test_create_group_with_rules_without_nodes_keeps_rules(self):
        """创建集群带规则但无节点时规则仍被保留。"""
        self.auth_client()
        payload = {
            'group_name': 'rule-empty-node-group',
            'group_leader': self.admin_user.id,
            'group_nodes': [],
            'rules': [
                {
                    'week': ['monday'],
                    'start_time': '09:00',
                    'end_time': '18:00',
                    'users': [self.admin_user.id],
                }
            ],
        }
        resp = self.client.post('/api/groups/', payload, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)

        group = Node_Group.objects.get(name='rule-empty-node-group')
        self.assertEqual(NodeGroupMembership.objects.filter(group=group).count(), 0)
        self.assertEqual(group.user_permission.count(), 1)
        rule = group.user_permission.first()
        self.assertTrue(rule.monday)
        self.assertEqual(str(rule.start_time), '09:00:00')

    def test_create_group_serializer_rejects_missing_required_fields(self):
        """创建序列化器拒绝缺失必填字段的请求。"""
        from src.apps.group.manager.serializers import GroupCreateSerializer

        serializer = GroupCreateSerializer(data={'group_nodes': [], 'rules': []})
        self.assertFalse(serializer.is_valid())
        self.assertIn('group_name', serializer.errors)
        self.assertIn('group_leader', serializer.errors)

    def test_get_group_detail(self):
        """集群详情返回节点列表、负责人与规则。"""
        from src.apps.node_manager.models import Node_BaseInfo

        node = self.create_node(name='detail-node')
        Node_BaseInfo.objects.create(node=node, online=True)
        group = self.create_group('detail-group', leader=self.admin_user)
        NodeGroupMembership.objects.create(node=node, group=group, primary=True)
        rule = Group_User_Permission.objects.create(
            monday=True, tuesday=True, wednesday=False,
            thursday=False, friday=True, saturday=False, sunday=False,
            start_time='08:00', end_time='17:00',
        )
        rule.user_list.add(self.admin_user)
        group.user_permission.add(rule)
        self.auth_client()
        resp = self.client.get(f'/api/groups/{group.id}')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(data['data']['group_name'], 'detail-group')
        self.assertEqual(data['data']['group_leader']['id'], self.admin_user.id)
        self.assertEqual(len(data['data']['node_list']), 1)
        self.assertEqual(data['data']['node_list'][0]['name'], 'detail-node')
        self.assertTrue(data['data']['node_list'][0]['online'])
        self.assertEqual(len(data['data']['rules']), 1)
        self.assertEqual(data['data']['rules'][0]['start_time'], '08:00')

    def test_get_group_detail_not_found(self):
        """集群不存在时详情接口返回不存在提示。"""
        self.auth_client()
        resp = self.client.get('/api/groups/99999')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(self._get_message_text(data), '节点组不存在')

    def test_edit_group(self):
        """编辑集群更新名称与描述。"""
        node = self.create_node(name='edit-node')
        group = self.create_group('edit-test', leader=self.admin_user)
        NodeGroupMembership.objects.create(node=node, group=group, primary=True)
        self.auth_client()
        payload = {
            'group_name': 'edited-name',
            'group_desc': 'edited desc',
            'group_leader': self.admin_user.id,
            'group_nodes': [{'uuid': str(node.uuid)}],
            'rules': [],
        }
        resp = self.client.put(f'/api/groups/{group.id}', payload, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        group.refresh_from_db()
        self.assertEqual(group.name, 'edited-name')
        self.assertEqual(group.description, 'edited desc')

    def test_edit_group_change_leader(self):
        """编辑集群可更换负责人。"""
        node = self.create_node(name='leader-edit-node')
        group = self.create_group('leader-test', leader=self.admin_user)
        NodeGroupMembership.objects.create(node=node, group=group, primary=True)
        self.auth_client()
        payload = {
            'group_name': 'leader-test',
            'group_desc': '',
            'group_leader': self.regular_user.id,
            'group_nodes': [{'uuid': str(node.uuid)}],
            'rules': [],
        }
        resp = self.client.put(f'/api/groups/{group.id}', payload, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        group.refresh_from_db()
        self.assertEqual(group.leader.id, self.regular_user.id)

    def test_edit_group_nodes(self):
        """编辑集群时替换节点列表。"""
        node1 = self.create_node(name='edit-node-1')
        node2 = self.create_node(name='edit-node-2')
        node3 = self.create_node(name='edit-node-3')
        group = self.create_group('node-edit-test', leader=self.admin_user)
        NodeGroupMembership.objects.create(node=node1, group=group, primary=True)
        NodeGroupMembership.objects.create(node=node2, group=group)
        self.auth_client()
        payload = {
            'group_name': 'node-edit-test',
            'group_desc': '',
            'group_leader': self.admin_user.id,
            'group_nodes': [{'uuid': str(node2.uuid)}, {'uuid': str(node3.uuid)}],
            'rules': [],
        }
        resp = self.client.put(f'/api/groups/{group.id}', payload, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        group.refresh_from_db()
        node_uuids = [str(row.node_id) for row in NodeGroupMembership.objects.filter(group=group)]
        self.assertIn(str(node2.uuid), node_uuids)
        self.assertIn(str(node3.uuid), node_uuids)
        self.assertNotIn(str(node1.uuid), node_uuids)

    def test_edit_group_empty_nodes(self):
        """编辑集群传空节点列表时清空全部节点成员关系。"""
        node = self.create_node(name='empty-nodes-node')
        group = self.create_group('empty-nodes-test', leader=self.admin_user)
        NodeGroupMembership.objects.create(node=node, group=group, primary=True)
        self.auth_client()
        payload = {
            'group_name': 'empty-nodes-test',
            'group_desc': '',
            'group_leader': self.admin_user.id,
            'group_nodes': [],
            'rules': [],
        }
        resp = self.client.put(f'/api/groups/{group.id}', payload, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertFalse(NodeGroupMembership.objects.filter(group=group).exists())

    def test_edit_group_not_found(self):
        """编辑不存在的集群返回 404。"""
        self.auth_client()
        payload = {
            'group_name': 'ghost-group',
            'group_desc': '',
            'group_leader': self.admin_user.id,
            'group_nodes': [],
            'rules': [],
        }
        resp = self.client.put('/api/groups/99999', payload, format='json')
        self.assertEqual(resp.status_code, 404)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('集群不存在', self._get_message_text(data))

    def test_edit_group_invalid_leader(self):
        """编辑集群时负责人不存在返回错误。"""
        group = self.create_group('bad-leader-edit', leader=self.admin_user)
        self.auth_client()
        payload = {
            'group_name': 'bad-leader-edit',
            'group_desc': '',
            'group_leader': 99999,
            'group_nodes': [],
            'rules': [],
        }
        resp = self.client.put(f'/api/groups/{group.id}', payload, format='json')
        self.assertEqual(resp.status_code, 400)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('负责人不存在', self._get_message_text(data))

    @patch('src.apps.group.manager.api.node_group.verify_otp_for_request', return_value=True)
    def test_delete_group(self, mock_otp):
        """通过 OTP 校验后删除集群成功。"""
        group = self.create_group('delete-me', leader=self.admin_user)
        self.auth_client()
        resp = self.client.delete(f'/api/groups/{group.id}', {'code': '123456'}, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertEqual(self._get_message_text(data), '删除集群成功')
        self.assertFalse(Node_Group.objects.filter(id=group.id).exists())

    @patch('src.apps.group.manager.api.node_group.verify_otp_for_request', return_value=True)
    def test_delete_group_unassigns_nodes(self, mock_otp):
        """删除集群后节点成员关系被解除分配。"""
        node = self.create_node(name='orphan-node')
        group = self.create_group('delete-with-nodes', leader=self.admin_user)
        NodeGroupMembership.objects.create(node=node, group=group, primary=True)
        self.assertTrue(NodeGroupMembership.objects.filter(node=node, group=group).exists())
        self.auth_client()
        resp = self.client.delete(f'/api/groups/{group.id}', {'code': '123456'}, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertFalse(NodeGroupMembership.objects.filter(node=node, group=group).exists())

    @patch('src.apps.group.manager.api.node_group.verify_otp_for_request', return_value=True)
    def test_delete_group_deletes_rules(self, mock_otp):
        """删除集群时级联删除使用权限规则。"""
        group = self.create_group('delete-with-rules', leader=self.admin_user)
        rule = Group_User_Permission.objects.create(
            monday=True, tuesday=False, wednesday=False,
            thursday=False, friday=False, saturday=False, sunday=False,
            start_time='09:00', end_time='17:00',
        )
        group.user_permission.add(rule)
        rule_id = rule.id
        self.auth_client()
        resp = self.client.delete(f'/api/groups/{group.id}', {'code': '123456'}, format='json')
        self.assertEqual(resp.status_code, 200)
        self.assertFalse(Group_User_Permission.objects.filter(id=rule_id).exists())

    @patch('src.apps.group.manager.api.node_group.verify_otp_for_request', return_value=False)
    def test_delete_group_requires_otp(self, mock_otp):
        """验证码（OTP）错误时返回验证失败且集群保留。"""
        group = self.create_group('otp-protected', leader=self.admin_user)
        self.auth_client()
        resp = self.client.delete(f'/api/groups/{group.id}', {'code': 'wrong'}, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(self._get_message_text(data), '操作验证失败，请检查您的手机令牌')
        self.assertTrue(Node_Group.objects.filter(id=group.id).exists())

    def test_delete_group_missing_code(self):
        """缺少验证码参数时返回参数不完整。"""
        group = self.create_group('no-code-delete', leader=self.admin_user)
        self.auth_client()
        resp = self.client.delete(f'/api/groups/{group.id}', {}, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(self._get_message_text(data), '参数不完整')

    @patch('src.apps.group.manager.api.node_group.verify_otp_for_request', return_value=True)
    def test_delete_group_not_found(self, mock_otp):
        """删除不存在的集群返回不存在提示。"""
        self.auth_client()
        resp = self.client.delete('/api/groups/99999', {'code': '123456'}, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertEqual(self._get_message_text(data), '集群不存在')

    def test_create_group_unauthenticated(self):
        """未认证创建集群返回 401/403。"""
        payload = {
            'group_name': 'unauth-group',
            'group_leader': self.admin_user.id,
            'group_nodes': [],
            'rules': [],
        }
        resp = self.client.post('/api/groups/', payload, format='json')
        self.assertIn(resp.status_code, [401, 403])

    def test_edit_group_unauthenticated(self):
        """未认证编辑集群返回 401/403。"""
        group = self.create_group('unauth-edit', leader=self.admin_user)
        payload = {
            'group_name': 'unauth-edit',
            'group_desc': '',
            'group_leader': self.admin_user.id,
            'group_nodes': [],
            'rules': [],
        }
        resp = self.client.put(f'/api/groups/{group.id}', payload, format='json')
        self.assertIn(resp.status_code, [401, 403])

    @patch('src.apps.group.manager.api.node_group.verify_otp_for_request', return_value=True)
    def test_delete_group_unauthenticated(self, mock_otp):
        """未认证删除集群返回 401/403。"""
        group = self.create_group('unauth-delete', leader=self.admin_user)
        resp = self.client.delete(f'/api/groups/{group.id}', {'code': '123456'}, format='json')
        self.assertIn(resp.status_code, [401, 403])


class GroupUtilTests(BaseTestCase):
    """集群工具类与集群联邦（federation）行为测试。"""

    def setUp(self):
        """重置集群数据，并为管理员预置联邦执行授权。"""
        super().setUp()
        _reset_groups_for_test()
        from src.apps.core.guard.models import GuardGrant

        GuardGrant.objects.create(
            kind_id="cluster.federation.execute",
            grantee_user_id=self.admin_user.id,
            lifetime="forever",
            max_risk=4,
            issued_by=self.admin_user.id,
        )

    def test_group_util_get_node_list(self):
        """工具类返回集群的全部节点。"""
        from src.apps.group.manager.utils.groupUtil import GroupUtil
        group = self.create_group('gutil-list-group')
        n1 = self.create_node(name='gutil-node-1')
        n2 = self.create_node(name='gutil-node-2')
        NodeGroupMembership.objects.create(node=n1, group=group, primary=True)
        NodeGroupMembership.objects.create(node=n2, group=group)
        gutil = GroupUtil(group)
        nodes = gutil.get_node_list()
        self.assertEqual(nodes.count(), 2)

    def test_group_util_add_node(self):
        """工具类添加节点时建立主节点成员关系。"""
        from src.apps.group.manager.utils.groupUtil import GroupUtil
        group = self.create_group('gutil-add-group')
        node = self.create_node(name='gutil-add-node')
        gutil = GroupUtil(group)
        gutil.add_node(node)
        membership = NodeGroupMembership.objects.get(node=node, group=group)
        self.assertTrue(membership.primary)

    def test_group_util_remove_node(self):
        """工具类移除节点后成员关系被删除。"""
        from src.apps.group.manager.utils.groupUtil import GroupUtil
        group = self.create_group('gutil-remove-group')
        node = self.create_node(name='gutil-remove-node')
        NodeGroupMembership.objects.create(node=node, group=group, primary=True)
        gutil = GroupUtil(group)
        gutil.remove_node(node)
        self.assertFalse(NodeGroupMembership.objects.filter(node=node, group=group).exists())

    def test_group_util_remove_all_nodes(self):
        """工具类移除全部节点成员关系。"""
        from src.apps.group.manager.utils.groupUtil import GroupUtil
        group = self.create_group('gutil-removeall-group')
        n1 = self.create_node(name='gutil-ra-1')
        n2 = self.create_node(name='gutil-ra-2')
        NodeGroupMembership.objects.create(node=n1, group=group, primary=True)
        NodeGroupMembership.objects.create(node=n2, group=group)
        gutil = GroupUtil(group)
        gutil.remove_all_nodes()
        self.assertEqual(NodeGroupMembership.objects.filter(group=group).count(), 0)

    def test_group_util_node_exists_true(self):
        """节点属于集群时成员查询命中。"""
        from src.apps.group.manager.utils.groupUtil import GroupUtil
        group = self.create_group('gutil-exists-group')
        node = self.create_node(name='gutil-exists-node')
        NodeGroupMembership.objects.create(node=node, group=group, primary=True)
        gutil = GroupUtil(group)
        self.assertTrue(gutil.get_node_list().filter(pk=node.pk).exists())

    def test_group_util_node_exists_false(self):
        """节点不属于集群时 node_exists 返回 False。"""
        from src.apps.group.manager.utils.groupUtil import GroupUtil
        group = self.create_group('gutil-notexists-group')
        node = self.create_node(name='gutil-notexists-node')
        gutil = GroupUtil(group)
        self.assertFalse(gutil.node_exists(node))

    def test_node_group_id_exists_true(self):
        """集群 ID 存在时返回 True。"""
        from src.apps.group.manager.utils.groupUtil import node_group_id_exists
        group = self.create_group('id-exists-group')
        self.assertTrue(node_group_id_exists(group.id))

    def test_node_group_id_exists_false(self):
        """集群 ID 不存在时返回 False。"""
        from src.apps.group.manager.utils.groupUtil import node_group_id_exists
        self.assertFalse(node_group_id_exists(99999))

    def test_node_group_name_exists_true(self):
        """集群名称存在时返回 True。"""
        from src.apps.group.manager.utils.groupUtil import node_group_name_exists
        self.create_group('name-exists-group')
        self.assertTrue(node_group_name_exists('name-exists-group'))

    def test_node_group_name_exists_false(self):
        """集群名称不存在时返回 False。"""
        from src.apps.group.manager.utils.groupUtil import node_group_name_exists
        self.assertFalse(node_group_name_exists('nonexistent-group-name'))

    def test_get_node_group_by_id(self):
        """按 ID 获取集群实例。"""
        from src.apps.group.manager.utils.groupUtil import get_node_group_by_id
        group = self.create_group('byid-group')
        result = get_node_group_by_id(group.id)
        self.assertEqual(result.name, 'byid-group')

    def test_get_node_group_by_name(self):
        """按名称获取集群实例。"""
        from src.apps.group.manager.utils.groupUtil import get_node_group_by_name
        self.create_group('byname-group')
        result = get_node_group_by_name('byname-group')
        self.assertIsNotNone(result)

    def test_get_group_nodes(self):
        """获取集群节点查询集。"""
        from src.apps.group.manager.utils.groupUtil import get_group_nodes
        group = self.create_group('gnodes-group')
        n1 = self.create_node(name='gnodes-1')
        NodeGroupMembership.objects.create(node=n1, group=group, primary=True)
        nodes = get_group_nodes(group)
        self.assertEqual(nodes.count(), 1)

    def test_group_util_remove_all_nodes_removes_memberships(self):
        """移除全部节点时清空所有成员关系（含非主节点）。"""
        from src.apps.group.manager.utils.groupUtil import GroupUtil

        group = self.create_group('remove-all-group')
        first = self.create_node(name='remove-all-1')
        second = self.create_node(name='remove-all-2')
        NodeGroupMembership.objects.create(node=first, group=group, primary=True)
        NodeGroupMembership.objects.create(node=second, group=group, primary=False)

        GroupUtil(group).remove_all_nodes()

        self.assertEqual(NodeGroupMembership.objects.filter(group=group).count(), 0)

    def test_get_group_by_node_uuid(self):
        """按节点 UUID 反查所属集群。"""
        from src.apps.group.manager.utils.groupUtil import get_group_by_node_uuid
        group = self.create_group('byuuid-group')
        node = self.create_node(name='byuuid-node')
        NodeGroupMembership.objects.create(node=node, group=group, primary=True)
        result = get_group_by_node_uuid(node.uuid)
        self.assertEqual(result.id, group.id)

    def test_create_node_group_user_permission_rule(self):
        """创建使用权限规则并正确映射星期、时段与用户。"""
        from src.apps.group.manager.utils.groupUtil import create_node_group_user_permission_rule
        from src.apps.group.manager.models import Group_User_Permission
        rule = create_node_group_user_permission_rule(
            week=['monday', 'wednesday', 'friday'],
            start_time='09:00',
            end_time='18:00',
            users=[self.admin_user.id],
        )
        self.assertIsInstance(rule, Group_User_Permission)
        self.assertTrue(rule.monday)
        self.assertTrue(rule.wednesday)
        self.assertTrue(rule.friday)
        self.assertFalse(rule.tuesday)
        self.assertIn('09:00', str(rule.start_time))
        self.assertIn('18:00', str(rule.end_time))
        self.assertIn(self.admin_user, rule.user_list.all())

    def test_create_node_group_user_permission_rule_invalid_user(self):
        """创建使用权限规则时非法用户被忽略。"""
        from src.apps.group.manager.utils.groupUtil import create_node_group_user_permission_rule
        rule = create_node_group_user_permission_rule(
            week=['monday'],
            start_time='09:00',
            end_time='18:00',
            users=[99999],
        )
        self.assertEqual(rule.user_list.count(), 0)

    def test_create_node_group_user_permission_rules(self):
        """批量创建多条使用权限规则。"""
        from src.apps.group.manager.utils.groupUtil import create_node_group_user_permission_rules
        rules = create_node_group_user_permission_rules([
            {
                'week': ['monday', 'tuesday'],
                'start_time': '08:00',
                'end_time': '12:00',
                'users': [self.admin_user.id],
            },
            {
                'week': ['friday'],
                'start_time': '14:00',
                'end_time': '18:00',
                'users': [self.regular_user.id],
            },
        ])
        self.assertEqual(len(rules), 2)
        self.assertTrue(rules[0].monday)
        self.assertTrue(rules[1].friday)
        self.assertIn(self.admin_user, rules[0].user_list.all())
        self.assertIn(self.regular_user, rules[1].user_list.all())

    def test_group_util_send_event_to_all_nodes_is_deprecated(self):
        """已废弃的事件发送接口调用时抛出 ValueError。"""
        from src.apps.group.manager.utils.groupUtil import GroupUtil, send_event_to_selection

        group = self.create_group('send-event-group')
        gutil = GroupUtil(group)
        with self.assertRaises(ValueError):
            gutil.send_event_to_all_nodes('test_event', {'key': 'value'})
        with self.assertRaises(ValueError):
            send_event_to_selection(None, 'test_event', {'key': 'value'})

    def test_federation_execute_enqueues_worker_task(self):
        """联邦执行以确定性幂等键入队 worker 任务。"""
        import uuid

        group = self.create_group('fed-exec-group', leader=self.admin_user)
        federation = ClusterFederation.objects.create(
            name='fed-exec',
            creator=self.admin_user,
        )
        FederationMember.objects.create(federation=federation, group=group, order=0)
        self.auth_client()
        request_key = uuid.uuid4()
        expected_task_id = str(uuid.uuid5(
            uuid.NAMESPACE_URL,
            f'tenon:federation:{federation.uuid}:{self.admin_user.id}:{request_key}',
        ))

        with patch('src.apps.workers.task_queue.TaskQueue.enqueue', return_value=expected_task_id) as enqueue:
            resp = self.client.post(
                f'/api/groups/federations/{federation.uuid}/execute',
                {'shell': 'echo ok', 'idempotency_key': str(request_key)},
                format='json',
            )

        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data['code'], 200)
        self.assertEqual(data['data']['task_id'], expected_task_id)
        self.assertEqual(data['data']['status'], 'queued')
        self.assertEqual(data['data']['phase'], 'queued')
        self.assertEqual(data['data']['total_groups'], 1)
        enqueue.assert_called_once()
        payload = enqueue.call_args.kwargs['payload']
        self.assertEqual(enqueue.call_args.kwargs['queue'], 'command_dispatch')
        self.assertEqual(enqueue.call_args.kwargs['task_type'], 'cluster_federation.execute')
        self.assertEqual(enqueue.call_args.kwargs['task_id'], expected_task_id)
        self.assertEqual(
            enqueue.call_args.kwargs['idempotency_key'],
            f'cluster-federation:{expected_task_id}',
        )
        self.assertEqual(payload['federation_uuid'], str(federation.uuid))
        self.assertEqual(payload['user_id'], self.admin_user.id)
        self.assertEqual(payload['shell'], 'echo ok')
        self.assertEqual(payload['execution_id'], expected_task_id)

    @patch('src.apps.core.audit.actions.write_registered_audit')
    def test_federation_create_records_registered_audit_after_commit(self, write_audit):
        """联邦创建在事务提交后写入已注册审计。"""
        group = self.create_group('fed-audit-create-group', leader=self.admin_user)
        self.auth_client()

        with self.captureOnCommitCallbacks(execute=True):
            response = self.client.post('/api/groups/federations', {
                'name': 'fed-audit-create',
                'members': [{'group_id': group.id, 'role': 'production', 'order': 0}],
            }, format='json')

        self.assertEqual(response.status_code, 200)
        self.assertTrue(any(
            call.kwargs.get('action_id') == 'cluster_federation.created'
            for call in write_audit.call_args_list
        ))

    @patch('src.apps.core.audit.actions.write_registered_audit')
    def test_federation_execute_records_audit_and_scoped_queue_placeholder(self, write_audit):
        """联邦执行记录审计并预留带作用域的队列占位结果。"""
        import uuid

        from src.apps.workers.task_queue import TaskQueue
        from src.util.cache_keys import CACHE_TTL_WORKER_SCOPED_RESULT

        group = self.create_group('fed-audit-execute-group', leader=self.admin_user)
        federation = ClusterFederation.objects.create(name='fed-audit-execute', creator=self.admin_user)
        FederationMember.objects.create(federation=federation, group=group, order=0)
        request_key = uuid.uuid4()
        self.auth_client()

        with (
            patch.object(TaskQueue, 'get_result', return_value=None),
            patch.object(TaskQueue, 'reserve_result', return_value=True) as reserve_result,
            patch.object(TaskQueue, 'enqueue'),
        ):
            response = self.client.post(
                f'/api/groups/federations/{federation.uuid}/execute',
                {'shell': 'uptime', 'idempotency_key': str(request_key)},
                format='json',
            )

        self.assertEqual(response.status_code, 200)
        task_id = response.json()['data']['task_id']
        reserve_result.assert_called_once()
        reserved_task_id, placeholder = reserve_result.call_args.args
        self.assertEqual(reserved_task_id, task_id)
        self.assertEqual(reserve_result.call_args.kwargs['ttl'], CACHE_TTL_WORKER_SCOPED_RESULT)
        self.assertEqual(placeholder['status'], 'queued')
        self.assertEqual(placeholder['scope']['kind'], 'cluster_federation')
        self.assertEqual(placeholder['scope']['federation_uuid'], str(federation.uuid))
        self.assertEqual(placeholder['scope']['actor_id'], self.admin_user.id)
        self.assertEqual(
            placeholder['scope']['result_ttl_seconds'],
            CACHE_TTL_WORKER_SCOPED_RESULT,
        )
        fingerprint = placeholder['scope']['request_fingerprint']
        self.assertEqual(len(fingerprint), 64)
        self.assertNotIn('uptime', fingerprint)
        self.assertTrue(any(
            call.kwargs.get('action_id') == 'cluster_federation.submitted'
            for call in write_audit.call_args_list
        ))

    def test_federation_execute_reuses_scoped_result_for_duplicate_request(self):
        """相同幂等键的重复请求复用作用域结果，不重复入队。"""
        import uuid

        group = self.create_group('fed-exec-idempotent-group', leader=self.admin_user)
        federation = ClusterFederation.objects.create(name='fed-exec-idempotent', creator=self.admin_user)
        FederationMember.objects.create(federation=federation, group=group, order=0)
        request_key = uuid.uuid4()
        task_id = str(uuid.uuid5(
            uuid.NAMESPACE_URL,
            f'tenon:federation:{federation.uuid}:{self.admin_user.id}:{request_key}',
        ))
        self.auth_client()

        with patch(
            'src.apps.workers.task_queue.TaskQueue.enqueue',
            return_value=task_id,
        ) as enqueue:
            first = self.client.post(
                f'/api/groups/federations/{federation.uuid}/execute',
                {
                    'shell': 'echo once',
                    'strategy': {'batch_size': 2, 'canary_count': 1},
                    'idempotency_key': str(request_key),
                },
                format='json',
            )
            response = self.client.post(
                f'/api/groups/federations/{federation.uuid}/execute',
                {
                    'shell': 'echo once',
                    'strategy': {'canary_count': 1, 'batch_size': 2},
                    'idempotency_key': str(request_key),
                },
                format='json',
            )

        self.assertEqual(first.status_code, 200)
        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['data']['task_id'], task_id)
        self.assertEqual(response.json()['data']['status'], 'queued')
        enqueue.assert_called_once()

    def test_federation_execute_rejects_changed_payload_for_the_same_key(self):
        """相同幂等键但载荷变化时返回 409 冲突。"""
        import uuid

        group = self.create_group('fed-exec-conflict-group', leader=self.admin_user)
        federation = ClusterFederation.objects.create(name='fed-exec-conflict', creator=self.admin_user)
        FederationMember.objects.create(federation=federation, group=group, order=0)
        request_key = uuid.uuid4()
        self.auth_client()

        with patch('src.apps.workers.task_queue.TaskQueue.enqueue') as enqueue:
            first = self.client.post(
                f'/api/groups/federations/{federation.uuid}/execute',
                {
                    'shell': 'echo original',
                    'strategy': {'batch_size': 2, 'max_parallel': 1},
                    'idempotency_key': str(request_key),
                },
                format='json',
            )
            conflict = self.client.post(
                f'/api/groups/federations/{federation.uuid}/execute',
                {
                    'shell': 'echo changed',
                    'strategy': {'max_parallel': 1, 'batch_size': 2},
                    'idempotency_key': str(request_key),
                },
                format='json',
            )

        self.assertEqual(first.status_code, 200)
        self.assertEqual(conflict.status_code, 409)
        self.assertEqual(conflict.json()['code'], 409)
        enqueue.assert_called_once()

    def test_federation_execution_status_returns_bound_worker_result(self):
        """执行状态接口返回绑定到该联邦的 worker 结果。"""
        import uuid

        group = self.create_group('fed-status-group', leader=self.admin_user)
        federation = ClusterFederation.objects.create(name='fed-status', creator=self.admin_user)
        FederationMember.objects.create(federation=federation, group=group, order=0)
        task_id = uuid.uuid4()
        self.auth_client()
        worker_result = {
            'status': 'ok',
            'scope': {
                'kind': 'cluster_federation',
                'federation_uuid': str(federation.uuid),
                'actor_id': self.admin_user.id,
            },
            'result': {
                'success': True,
                'federation_uuid': str(federation.uuid),
                'phase': 'completed',
                'total_groups': 1,
                'completed_groups': 1,
                'aborted_group': '',
                'abort_reason': '',
                'duration_ms': 12,
                'members': [],
            },
        }

        with patch('src.apps.workers.task_queue.TaskQueue.get_result', return_value=worker_result):
            response = self.client.get(
                f'/api/groups/federations/{federation.uuid}/executions/{task_id}'
            )

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.json()['data']['task_id'], str(task_id))
        self.assertEqual(response.json()['data']['phase'], 'completed')
        self.assertEqual(response.json()['data']['completed_groups'], 1)

    def test_federation_execution_status_rejects_cross_federation_task_result(self):
        """跨联邦的任务结果被拒绝并返回 404。"""
        import uuid

        group = self.create_group('fed-status-scope-group', leader=self.admin_user)
        requested = ClusterFederation.objects.create(name='fed-status-requested', creator=self.admin_user)
        other = ClusterFederation.objects.create(name='fed-status-other', creator=self.admin_user)
        FederationMember.objects.create(federation=requested, group=group, order=0)
        FederationMember.objects.create(federation=other, group=group, order=0)
        self.auth_client()
        task_id = uuid.uuid4()
        worker_result = {
            'status': 'ok',
            'scope': {
                'kind': 'cluster_federation',
                'federation_uuid': str(other.uuid),
                'actor_id': self.admin_user.id,
            },
            'result': {'federation_uuid': str(other.uuid)},
        }

        with patch('src.apps.workers.task_queue.TaskQueue.get_result', return_value=worker_result):
            response = self.client.get(
                f'/api/groups/federations/{requested.uuid}/executions/{task_id}'
            )

        self.assertEqual(response.status_code, 404)

    def test_federation_execution_status_rejects_unknown_and_cross_actor_tasks(self):
        """未知任务与他人发起的任务均被拒绝并返回 404。"""
        import uuid

        group = self.create_group('fed-status-owner-group', leader=self.admin_user)
        federation = ClusterFederation.objects.create(name='fed-status-owner', creator=self.admin_user)
        FederationMember.objects.create(federation=federation, group=group, order=0)
        role = self.create_role(
            'federation-executor',
            permissions=['cluster.group.read', 'cluster.federation.read', 'cluster.federation.execute'],
        )
        executor = self.create_user('federation-executor', role=role)
        GroupAccessPolicy.objects.create(group=group, user=executor)
        sync_group_access_grants()
        task_id = uuid.uuid4()
        self.auth_client(generate_access_token(executor.id, executor.userName))
        owned_by_admin = {
            'status': 'running',
            'scope': {
                'kind': 'cluster_federation',
                'federation_uuid': str(federation.uuid),
                'actor_id': self.admin_user.id,
            },
        }

        with patch('src.apps.workers.task_queue.TaskQueue.get_result', return_value=None):
            unknown = self.client.get(
                f'/api/groups/federations/{federation.uuid}/executions/{task_id}'
            )
        with patch('src.apps.workers.task_queue.TaskQueue.get_result', return_value=owned_by_admin):
            cross_actor = self.client.get(
                f'/api/groups/federations/{federation.uuid}/executions/{task_id}'
            )

        self.assertEqual(unknown.status_code, 404)
        self.assertEqual(cross_actor.status_code, 404)

    def test_federation_execute_worker_handler_registered(self):
        """联邦执行的 worker handler 已注册。"""
        import src.apps.workers.handlers  # noqa: F401
        from src.apps.workers.task_queue import get_handler

        self.assertTrue(callable(get_handler('cluster_federation.execute')))

    def test_federation_execution_reuses_a_stable_member_task_after_retry(self):
        """重试后复用稳定的成员任务，命令保留首次内容。"""
        import uuid

        from asgiref.sync import async_to_sync
        from src.apps.group.commandExecution.services.federation_dispatcher import FederationDispatcher

        group = self.create_group('fed-stable-member-group', leader=self.admin_user)
        federation = ClusterFederation.objects.create(name='fed-stable-member', creator=self.admin_user)
        execution_id = str(uuid.uuid4())
        first_dispatcher = FederationDispatcher(
            federation,
            'echo first',
            execution_id=execution_id,
        )
        retry_dispatcher = FederationDispatcher(
            federation,
            'echo changed-on-retry',
            execution_id=execution_id,
        )

        # async_to_sync 会让 thread_sensitive ORM 调用回到 TestCase 所在
        # 线程，避免 SQLite 外层测试事务被另一个连接锁住。
        first = async_to_sync(first_dispatcher._create_task)(group, self.admin_user)
        retried = async_to_sync(retry_dispatcher._create_task)(group, self.admin_user)

        self.assertEqual(first.uuid, retried.uuid)
        self.assertEqual(retried.shell, 'echo first')

    def test_federation_read_filters_members_outside_group_object_scope(self):
        """联邦读取过滤掉对象权限范围之外的成员集群。"""
        visible_group = self.create_group('fed-visible-group', leader=self.admin_user)
        hidden_group = self.create_group('fed-hidden-group', leader=self.admin_user)
        visible_federation = ClusterFederation.objects.create(name='fed-visible', creator=self.admin_user)
        hidden_federation = ClusterFederation.objects.create(name='fed-hidden', creator=self.admin_user)
        FederationMember.objects.create(federation=visible_federation, group=visible_group, order=0)
        FederationMember.objects.create(federation=hidden_federation, group=hidden_group, order=0)
        role = self.create_role('federation-reader', permissions=['cluster.federation.read', 'cluster.group.read'])
        reader = self.create_user('federation-reader', role=role)
        GroupAccessPolicy.objects.create(group=visible_group, user=reader)
        sync_group_access_grants()
        self.auth_client(generate_access_token(reader.id, reader.userName))

        response = self.client.get('/api/groups/federations')

        self.assertEqual(response.status_code, 200)
        names = [item['name'] for item in response.json()['data']['federations']]
        self.assertEqual(names, ['fed-visible'])

    def test_federation_read_permission_cannot_create(self):
        """仅有读取权限的用户不能创建联邦。"""
        group = self.create_group('fed-read-only-group', leader=self.admin_user)
        role = self.create_role('federation-read-only', permissions=['cluster.federation.read', 'cluster.group.read'])
        reader = self.create_user('federation-read-only', role=role)
        GroupAccessPolicy.objects.create(group=group, user=reader)
        sync_group_access_grants()
        self.auth_client(generate_access_token(reader.id, reader.userName))

        response = self.client.post('/api/groups/federations', {
            'name': 'forbidden-federation',
            'members': [{'group_id': group.id, 'role': 'production', 'order': 0}],
        }, format='json')

        self.assertEqual(response.status_code, 403)
        self.assertFalse(ClusterFederation.objects.filter(name='forbidden-federation').exists())

    def test_federation_write_still_rejects_an_inaccessible_member_group(self):
        """联邦写入仍拒绝不可访问的成员集群。"""
        allowed_group = self.create_group('fed-write-allowed', leader=self.admin_user)
        denied_group = self.create_group('fed-write-denied', leader=self.admin_user)
        role = self.create_role(
            'federation-writer',
            permissions=['cluster.federation.read', 'cluster.federation.write', 'cluster.group.read'],
        )
        writer = self.create_user('federation-writer', role=role)
        GroupAccessPolicy.objects.create(group=allowed_group, user=writer)
        sync_group_access_grants()
        self.auth_client(generate_access_token(writer.id, writer.userName))

        allowed_response = self.client.post('/api/groups/federations', {
            'name': 'allowed-federation',
            'members': [{'group_id': allowed_group.id, 'role': 'production', 'order': 0}],
        }, format='json')
        denied_response = self.client.post('/api/groups/federations', {
            'name': 'denied-federation',
            'members': [{'group_id': denied_group.id, 'role': 'production', 'order': 0}],
        }, format='json')

        self.assertEqual(allowed_response.status_code, 200)
        self.assertEqual(denied_response.status_code, 403)
        self.assertFalse(ClusterFederation.objects.filter(name='denied-federation').exists())


class NodeGroupV1ModelTests(BaseTestCase):
    """节点组成员关系与访问策略模型（V1）的可用性测试。"""

    def test_node_group_membership_and_access_policy_are_available(self):
        """节点成员关系与访问策略可创建且字段可正确读取。"""
        group = self.create_group('v1-membership-group')
        node = self.create_node(name='v1-membership-node')

        membership = NodeGroupMembership.objects.create(node=node, group=group, primary=True)
        policy = GroupAccessPolicy.objects.create(group=group, user=self.regular_user)

        self.assertTrue(membership.primary)
        self.assertEqual(str(membership.node.uuid), str(node.uuid))
        self.assertEqual(policy.user, self.regular_user)


class DynamicGroupTests(BaseTestCase):
    """动态集群规则解析测试。"""

    def setUp(self):
        """每个用例前重置集群数据。"""
        super().setUp()
        _reset_groups_for_test()

    def test_resolve_dynamic_group_materializes_rule_nodes(self):
        """动态规则解析将匹配节点物化到解析结果表。"""
        from src.apps.group.manager.models import NodeGroupResolution, NodeGroupRule
        from src.apps.group.manager.services.group_resolver import group_resolver
        from src.apps.group.manager.services.group_service import GroupService
        from src.apps.node_manager.models import Node_BaseInfo

        linux_node = self.create_node(name='linux-node')
        Node_BaseInfo.objects.create(
            node=linux_node,
            system='Linux',
            hostname='linux-host-dynamic-001',
            architecture='x86_64',
        )
        windows_node = self.create_node(name='windows-node')
        Node_BaseInfo.objects.create(
            node=windows_node,
            system='Windows',
            hostname='windows-host-dynamic-001',
            architecture='x86_64',
        )

        group = self.create_group('dynamic-group', leader=self.admin_user)
        NodeGroupRule.objects.create(
            group=group,
            kind='dynamic',
            expression={
                'all': [
                    {'key': 'hostname', 'op': '=', 'value': 'linux-host-dynamic-001'},
                ]
            },
        )

        matched_count = GroupService.resolve_dynamic_group(group)
        self.assertEqual(matched_count, 1)

        resolutions = NodeGroupResolution.objects.filter(group=group, source='rule')
        self.assertEqual(resolutions.count(), 1)
        self.assertEqual(str(resolutions.first().node_id), str(linux_node.uuid))

        selection = group_resolver.resolve(group, user=self.admin_user)
        self.assertEqual({str(node.uuid) for node in selection.nodes}, {str(linux_node.uuid)})

    def test_resolve_dynamic_group_clears_stale_results_on_invalid_expression(self):
        """规则表达式非法时清空陈旧解析结果并归零命中数。"""
        from src.apps.group.manager.models import NodeGroupResolution, NodeGroupRule
        from src.apps.group.manager.services.group_service import GroupService

        node = self.create_node(name='invalid-rule-node')
        group = self.create_group('invalid-rule-group', leader=self.admin_user)
        NodeGroupRule.objects.create(
            group=group,
            kind='dynamic',
            expression={
                'all': 'not-a-list',
            },
        )
        NodeGroupResolution.objects.create(
            group=group,
            node=node,
            source='rule',
        )

        matched_count = GroupService.resolve_dynamic_group(group)
        self.assertEqual(matched_count, 0)
        self.assertEqual(NodeGroupResolution.objects.filter(group=group, source='rule').count(), 0)

        rule = NodeGroupRule.objects.get(group=group)
        self.assertEqual(rule.last_resolved_count, 0)
        self.assertIsNotNone(rule.last_resolved_at)
