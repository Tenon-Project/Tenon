"""节点列表与详情 API 字段别名契约测试。

验证列表与详情接口返回一致的字段别名（uuid/node_uuid、name/node_name 等）。
"""
from __future__ import annotations

from src.tests.base import BaseTestCase


class NodeApiContractTests(BaseTestCase):
    """验证节点 API 的字段别名契约一致性。"""

    def test_node_list_and_detail_return_consistent_field_aliases(self):
        """节点列表与详情返回一致的多套字段别名。"""
        from src.apps.group.manager.models import NodeGroupMembership
        from src.apps.node_manager.models import Node_Tag

        group = self.create_group("contract-group")
        node = self.create_node("contract-node", description="contract desc")
        tag = Node_Tag.objects.create(tag_name="prod")
        node.tags.add(tag)
        NodeGroupMembership.objects.create(node=node, group=group, primary=True)
        self.auth_client()

        list_response = self.client.get("/api/nodes/", {"page": 1, "pageSize": 20})
        list_payload = list_response.json()
        self.assertEqual(list_response.status_code, 200)
        self.assertEqual(list_payload["status"], 1)
        list_item = list_payload["data"]["list"][0]
        self.assertEqual(list_item["uuid"], str(node.uuid))
        self.assertEqual(list_item["node_uuid"], str(node.uuid))
        self.assertEqual(list_item["name"], "contract-node")
        self.assertEqual(list_item["node_name"], "contract-node")
        self.assertEqual(list_item["description"], "contract desc")
        self.assertEqual(list_item["node_desc"], "contract desc")
        self.assertEqual(list_item["node_description"], "contract desc")
        self.assertEqual(list_item["group"], "contract-group")
        self.assertEqual(list_item["node_group"], {"group_id": group.id, "group_name": "contract-group"})
        self.assertEqual(list_item["tags"], ["prod"])
        self.assertEqual(list_item["node_tags"], ["prod"])

        detail_response = self.client.get(f"/api/nodes/{node.uuid}")
        detail_payload = detail_response.json()
        self.assertEqual(detail_response.status_code, 200)
        self.assertEqual(detail_payload["status"], 1)
        detail = detail_payload["data"]
        self.assertEqual(detail["uuid"], str(node.uuid))
        self.assertEqual(detail["node_uuid"], str(node.uuid))
        self.assertEqual(detail["name"], "contract-node")
        self.assertEqual(detail["node_name"], "contract-node")
        self.assertEqual(detail["description"], "contract desc")
        self.assertEqual(detail["node_desc"], "contract desc")
        self.assertEqual(detail["node_description"], "contract desc")
        self.assertEqual(detail["group"], "contract-group")
        self.assertEqual(detail["node_group"], {"group_id": group.id, "group_name": "contract-group"})
        self.assertEqual(detail["tags"], ["prod"])
        self.assertEqual(detail["node_tags"], ["prod"])
