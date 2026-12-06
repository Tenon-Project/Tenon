from src.tests.base import BaseTestCase


class AuditTerminalRecordRouteTests(BaseTestCase):
    def test_audit_terminal_record_nodes_alias_matches_legacy_node_route(self):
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
