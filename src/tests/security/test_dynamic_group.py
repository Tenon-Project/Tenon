from src.tests.base import BaseTestCase


class DynamicGroupSecurityTest(BaseTestCase):
    def test_regular_user_cannot_edit_group_rule_or_resolve(self):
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
        group = self.create_group('security-dynamic-group-view', leader=self.admin_user)
        self.auth_client(self.regular_token)

        resp = self.client.get(f'/api/groups/{group.id}/resolved-nodes')
        self.assertEqual(resp.status_code, 403)
