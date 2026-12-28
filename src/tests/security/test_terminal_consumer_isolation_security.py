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
    """终端 WebSocket 票据隔离、Pivot 权限与 SSRF 防护测试集。"""

    def test_terminal_ticket_requires_terminal_permission_separate_from_live(self) -> None:
        """验证申请终端票据需要独立的终端权限，且票据内不泄露终端信息与节点签名密钥。"""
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
                {"kind": "terminal", "os_user": "root"},
                format="json",
            )

        self.assertEqual(live_resp.status_code, 200)
        self.assertEqual(term_resp.status_code, 403)
        ticket = live_resp.json()["data"]["ticket"]
        self.assertNotIn("terminal", stored[ticket])
        self.assertNotIn("node_sign_key", stored[ticket])

    def test_terminal_ticket_rejects_legacy_ssh_pivot_fields_and_allows_local_pty(self) -> None:
        """验证终端票据拒绝旧版 SSH 中转字段以防 SSRF，同时放行本地 PTY 申请。"""
        role = self.create_role("term-local-pty-sec", permissions=["node.view", "node.view_all", "node.terminal.connect"])
        user = self.create_user("term-local-pty-user-sec", role=role)
        node = self.create_node("terminal-pivot-node")
        Node_BaseInfo.objects.create(node=node, online=True, hostname="terminal-pivot-node", system="Linux")

        self.auth_client(generate_access_token(user.id, user.userName))
        legacy_ssh = self.client.post(
            f"/api/nodes/{node.uuid}/ws-ticket",
            {"kind": "terminal", "host": "93.184.216.34", "port": 22, "username": "ops", "encrypted_password": "pw"},
            format="json",
        )
        self.assertEqual(legacy_ssh.status_code, 400)

        self.auth_client()
        local_pty = self.client.post(
            f"/api/nodes/{node.uuid}/ws-ticket",
            {"kind": "terminal", "os_user": "ops", "cols": 100, "rows": 30},
            format="json",
        )
        self.assertEqual(local_pty.status_code, 200)
