"""动态节点组规则编辑与解析结果的越权防护测试。"""

from src.tests.base import BaseTestCase


class DynamicGroupSecurityTest(BaseTestCase):
    """动态组规则接口对普通用户的访问控制。"""

    def test_regular_user_cannot_edit_group_rule_or_resolve(self):
        """普通用户不能修改组规则或触发解析。"""
        group = self.create_group('security-dynamic-group', leader=self.admin_user)
        self.auth_client(self.regular_token)

        payload = {
            'kind': 'dynamic',
            'expression': {
                'all': [
                    {'key': 'system', 'op': '=', 'value': 'Linux'},
                ]
            },
        }

        put_resp = self.client.put(f'/api/groups/{group.id}/rule', payload, format='json')
        self.assertEqual(put_resp.status_code, 403)

        post_resp = self.client.post(f'/api/groups/{group.id}/rule/resolve', {}, format='json')
        self.assertEqual(post_resp.status_code, 403)

    def test_regular_user_cannot_view_resolved_nodes(self):
        """普通用户不能查看解析出的节点列表。"""
        group = self.create_group('security-dynamic-group-view', leader=self.admin_user)
        self.auth_client(self.regular_token)

        resp = self.client.get(f'/api/groups/{group.id}/resolved-nodes')
        self.assertEqual(resp.status_code, 403)
