"""规则预览端点集成测试 — POST /api/groups/<id>/rule/preview"""
from src.tests.base import BaseTestCase

from src.apps.group.manager.models import NodeGroupResolution, NodeGroupRule
from src.apps.node_manager.models import Node_BaseInfo


class RulePreviewTest(BaseTestCase):
    def _url(self, group_id: int) -> str:
        return f'/api/groups/{group_id}/rule/preview'

    def _create_node_with_baseinfo(self, name, system="Linux", hostname=None, arch="x86_64"):
        node = self.create_node(name=name)
        Node_BaseInfo.objects.create(
            node=node,
            system=system,
            system_release="22.04",
            architecture=arch,
            hostname=hostname or name,
        )
        return node

    def test_valid_rule_returns_matching_nodes(self):
        self._create_node_with_baseinfo("linux-node", system="Linux")
        self._create_node_with_baseinfo("windows-node", system="Windows")

        group = self.create_group('preview-match', leader=self.admin_user)
        self.auth_client(self.admin_token)

        payload = {
            "expression": {
                "all": [
                    {"key": "system", "op": "=", "value": "Linux"},
                ]
            }
        }
        resp = self.client.post(self._url(group.id), payload, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()["data"]
        self.assertEqual(data["total"], 1)
        self.assertEqual(data["nodes"][0]["name"], "linux-node")
        self.assertIn("uuid", data["nodes"][0])
        self.assertIn("matched_conditions", data["nodes"][0])

    def test_matched_conditions_contains_leaf_conditions(self):
        self._create_node_with_baseinfo("target-node", system="Linux", hostname="web-01")

        group = self.create_group('preview-conds', leader=self.admin_user)
        self.auth_client(self.admin_token)

        payload = {
            "expression": {
                "all": [
                    {"key": "system", "op": "=", "value": "Linux"},
                    {"key": "hostname", "op": "starts_with", "value": "web"},
                ]
            }
        }
        resp = self.client.post(self._url(group.id), payload, format='json')
        self.assertEqual(resp.status_code, 200)
        node_data = resp.json()["data"]["nodes"][0]
        self.assertEqual(len(node_data["matched_conditions"]), 2)

    def test_no_matching_nodes_returns_empty_list(self):
        self._create_node_with_baseinfo("linux-node", system="Linux")

        group = self.create_group('preview-empty', leader=self.admin_user)
        self.auth_client(self.admin_token)

        payload = {
            "expression": {
                "all": [
                    {"key": "system", "op": "=", "value": "Windows"},
                ]
            }
        }
        resp = self.client.post(self._url(group.id), payload, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()["data"]
        self.assertEqual(data["total"], 0)
        self.assertEqual(data["nodes"], [])

    def test_invalid_expression_returns_400(self):
        group = self.create_group('preview-invalid', leader=self.admin_user)
        self.auth_client(self.admin_token)

        payload = {"expression": {"all": []}}
        resp = self.client.post(self._url(group.id), payload, format='json')
        self.assertEqual(resp.status_code, 400)
        self.assertIn("不合法", resp.json().get("message", ""))

    def test_invalid_operator_returns_400(self):
        group = self.create_group('preview-bad-op', leader=self.admin_user)
        self.auth_client(self.admin_token)

        payload = {
            "expression": {
                "all": [
                    {"key": "system", "op": "regex_match", "value": ".*"},
                ]
            }
        }
        resp = self.client.post(self._url(group.id), payload, format='json')
        self.assertEqual(resp.status_code, 400)

    def test_no_persistence_of_resolution_or_rule(self):
        self._create_node_with_baseinfo("persist-test", system="Linux")
        group = self.create_group('preview-no-persist', leader=self.admin_user)
        self.auth_client(self.admin_token)

        payload = {
            "expression": {
                "all": [
                    {"key": "system", "op": "=", "value": "Linux"},
                ]
            }
        }
        self.client.post(self._url(group.id), payload, format='json')

        self.assertFalse(NodeGroupRule.objects.filter(group=group).exists())
        self.assertFalse(NodeGroupResolution.objects.filter(group=group).exists())

    def test_nonexistent_group_returns_404(self):
        self.auth_client(self.admin_token)
        resp = self.client.post(self._url(99999), {"expression": {"all": []}}, format='json')
        self.assertEqual(resp.status_code, 404)

    def test_unauthenticated_returns_401(self):
        group = self.create_group('preview-unauth', leader=self.admin_user)
        resp = self.client.post(self._url(group.id), {"expression": {}}, format='json')
        self.assertIn(resp.status_code, [401, 403])

    def test_any_logic_matches_subset(self):
        self._create_node_with_baseinfo("linux-node", system="Linux")
        self._create_node_with_baseinfo("windows-node", system="Windows")
        self._create_node_with_baseinfo("mac-node", system="Darwin")

        group = self.create_group('preview-any', leader=self.admin_user)
        self.auth_client(self.admin_token)

        payload = {
            "expression": {
                "any": [
                    {"key": "system", "op": "=", "value": "Linux"},
                    {"key": "system", "op": "=", "value": "Darwin"},
                ]
            }
        }
        resp = self.client.post(self._url(group.id), payload, format='json')
        self.assertEqual(resp.status_code, 200)
        data = resp.json()["data"]
        self.assertEqual(data["total"], 2)
        matched_names = {n["name"] for n in data["nodes"]}
        self.assertEqual(matched_names, {"linux-node", "mac-node"})
