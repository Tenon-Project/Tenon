"""终端 WS 票据隔离、Pivot 权限与 SSRF 防护安全测试（替代旧 Channels terminal_control 测试）。"""
from __future__ import annotations

from unittest.mock import patch

from django.test import override_settings

from src.apps.node_manager.models import Node_BaseInfo
from src.tests.base import BaseTestCase
from src.util.jwtUtils import generate_access_token


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)
class TerminalConsumerIsolationSecurityTests(BaseTestCase):
    def test_terminal_ticket_requires_terminal_permission_separate_from_live(self) -> None:
        role = self.create_role("live-only-role-sec", permissions=["node.view", "node.view_all"])
        user = self.create_user("live-only-user-sec", role=role)
        node = self.create_node("terminal-sec-node")
        Node_BaseInfo.objects.create(node=node, online=True, hostname="terminal-sec-node", system="Linux")

        self.auth_client(generate_access_token(user.id, user.userName))
        stored: dict[str, dict[str, object]] = {}
        with patch(
            "src.apps.node_manager.api.ws_ticket._store_ws_ticket",
            side_effect=lambda ticket, payload: stored.__setitem__(ticket, payload),
        ):
            live_resp = self.client.post(f"/api/nodes/{node.uuid}/ws-ticket", {"kind": "live"}, format="json")
            term_resp = self.client.post(
                f"/api/nodes/{node.uuid}/ws-ticket",
                {"kind": "terminal", "host": "127.0.0.1", "port": 22, "username": "root"},
                format="json",
            )

        self.assertEqual(live_resp.status_code, 200)
        self.assertEqual(term_resp.status_code, 403)
        ticket = live_resp.json()["data"]["ticket"]
        self.assertNotIn("terminal", stored[ticket])
        self.assertNotIn("node_sign_key", stored[ticket])

    def test_pivot_requires_permission_and_blocks_ssrf_targets(self) -> None:
        no_pivot_role = self.create_role("term-no-pivot-sec", permissions=["node.view", "node.view_all", "node.terminal.connect"])
        no_pivot_user = self.create_user("term-no-pivot-user-sec", role=no_pivot_role)
        node = self.create_node("terminal-pivot-node")
        Node_BaseInfo.objects.create(node=node, online=True, hostname="terminal-pivot-node", system="Linux")

        self.auth_client(generate_access_token(no_pivot_user.id, no_pivot_user.userName))
        denied_pivot = self.client.post(
            f"/api/nodes/{node.uuid}/ws-ticket",
            {"kind": "terminal", "host": "93.184.216.34", "port": 22, "username": "ops", "encrypted_password": "pw"},
            format="json",
        )
        self.assertEqual(denied_pivot.status_code, 403)

        self.auth_client()
        blocked_ssrf = self.client.post(
            f"/api/nodes/{node.uuid}/ws-ticket",
            {"kind": "terminal", "host": "169.254.169.254", "port": 22, "username": "ops", "encrypted_password": "pw"},
            format="json",
        )
        self.assertEqual(blocked_ssrf.status_code, 403)
        self.assertEqual(blocked_ssrf.json()["code"], "SSRF_BLOCKED")
