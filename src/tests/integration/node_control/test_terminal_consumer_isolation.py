"""浏览器 WS 票据隔离边界集成测试（替代旧 Channels terminal_control 测试）。"""
from __future__ import annotations

from unittest.mock import patch

from django.test import override_settings

from src.apps.node_manager.models import Node_BaseInfo
from src.tests.base import BaseTestCase
from src.util.jwtUtils import generate_access_token


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)
class TerminalConsumerIsolationIntegrationTests(BaseTestCase):
    """验证节点终端与 live 监控 WS 票据各自独立签发与权限隔离。"""

    def test_live_and_terminal_tickets_carry_distinct_kinds_and_isolated_claims(self) -> None:
        """live 与 terminal 票据类型不同且声明隔离，越权/旧格式被拒。"""
        live_only_role = self.create_role("live-only-role", permissions=["node.view", "node.view_all"])
        live_only_user = self.create_user("live-only-user", permission_group=live_only_role)
        node = self.create_node("terminal-integration-node")
        Node_BaseInfo.objects.create(node=node, online=True, hostname="terminal-integration-node", system="Linux")

        self.auth_client(generate_access_token(live_only_user.id, live_only_user.userName))
        stored: dict[str, dict[str, object]] = {}
        with patch(
            "src.apps.node_manager.api.ws_ticket._store_ws_ticket",
            side_effect=lambda ticket, payload: stored.__setitem__(ticket, payload),
        ):
            live_resp = self.client.post(f"/api/nodes/{node.uuid}/ws-ticket", {"kind": "live"}, format="json")
            denied_term = self.client.post(
                f"/api/nodes/{node.uuid}/ws-ticket",
                {"kind": "terminal", "os_user": "root", "cols": 80, "rows": 24},
                format="json",
            )
            legacy_term = self.client.post(
                f"/api/nodes/{node.uuid}/ws-ticket",
                {"kind": "terminal", "host": "127.0.0.1", "port": 22, "username": "root"},
                format="json",
            )

        self.assertEqual(live_resp.status_code, 200)
        self.assertEqual(denied_term.status_code, 403)
        self.assertEqual(legacy_term.status_code, 400)
        self.assertEqual(len(stored), 1)
        ticket = live_resp.json()["data"]["ticket"]
        self.assertEqual(stored[ticket]["kind"], "live")
        self.assertNotIn("terminal", stored[ticket])
