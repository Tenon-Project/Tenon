"""审计模块终端记录路由别名的单元测试。"""
from src.tests.base import BaseTestCase


class AuditTerminalRecordRouteTests(BaseTestCase):
    """审计侧终端记录路由与旧节点路由的一致性测试。"""

    def test_audit_terminal_record_nodes_alias_matches_legacy_node_route(self):
        """审计侧节点列表别名应与旧节点路由返回一致结果。"""
        self.auth_client()
        node = self.create_node(name="audit-terminal-route-node")

        audit_resp = self.client.get("/api/audit/terminal-records/nodes")
        legacy_resp = self.client.get("/api/nodes/terminal-records/nodes")

        self.assertEqual(audit_resp.status_code, 200)
        self.assertEqual(legacy_resp.status_code, 200)
        self.assertEqual(audit_resp.json()["status"], 1)
        self.assertEqual(legacy_resp.json()["status"], 1)
        self.assertIn(str(node.uuid), {str(item["id"]) for item in audit_resp.json()["data"]})

    def test_audit_terminal_record_download_alias_keeps_path_validation(self):
        """下载别名路由必须保留路径穿越校验。"""
        self.auth_client()
        node = self.create_node(name="audit-terminal-download-node")

        resp = self.client.get(
            "/api/audit/terminal-records/download",
            {
                "node_uuid": str(node.uuid),
                "session_uuid": "../../../Tenon/settings",
            },
        )

        self.assertEqual(resp.status_code, 400)
        self.assertEqual(resp.json()["status"], -1)
