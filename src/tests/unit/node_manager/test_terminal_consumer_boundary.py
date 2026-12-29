"""Go Gateway WS 票据签发、权限隔离与纯本地 PTY 边界测试。"""
from __future__ import annotations

from unittest.mock import patch

from django.test import override_settings

from src.apps.node_manager.utils.nodeUtil import save_node_token_secret
from src.tests.base import BaseTestCase
from src.util.jwtUtils import generate_access_token


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)
class TerminalWsTicketBoundaryTests(BaseTestCase):
    """验证 /api/nodes/<uuid>/ws-ticket 权限校验与纯本地 PTY 字段白名单边界。"""

    def test_live_ticket_requires_node_view_permission(self) -> None:
        """无 node.view 权限的用户申请 live 票据被拒绝。"""
        node = self.create_node("ws-ticket-live")
        role = self.create_role("no-view-role", permissions=[])
        user = self.create_user("no-view-user", permission_group=role)
        self.auth_client(generate_access_token(user.id, user.userName))

        resp = self.client.post(
            f"/api/nodes/{node.uuid}/ws-ticket",
            {"kind": "live"},
            format="json",
        )
        self.assertEqual(resp.status_code, 403)

    def test_terminal_ticket_rejects_legacy_ssh_fields(self) -> None:
        """终端票据请求携带旧版 SSH 字段或未知字段时一律拒绝。"""
        node = self.create_node("ws-ticket-term")
        role = self.create_role("term-only-role", permissions=["node.view", "node.terminal.connect"])
        term_user = self.create_user("term-only-user", permission_group=role)
        self.auth_client(generate_access_token(term_user.id, term_user.userName))

        for bad_payload in (
            {"kind": "terminal", "host": "10.0.0.50", "port": 22},
            {"kind": "terminal", "encrypted_password": "secret"},
            {"kind": "terminal", "allow_pivot": True},
            {"kind": "terminal", "password_encrypted": "secret"},
            {"kind": "terminal", "username": "root"},
            {"kind": "terminal", "unknown_field": True},
        ):
            resp = self.client.post(
                f"/api/nodes/{node.uuid}/ws-ticket",
                bad_payload,
                format="json",
            )
            self.assertEqual(resp.status_code, 400)

    def test_terminal_ticket_issues_local_pty_payload_without_ssh_fields(self) -> None:
        """合法终端票据只签发本地 PTY 配置，不含任何 SSH 字段。"""
        node = self.create_node("ws-ticket-ok")
        save_node_token_secret(node, "node-ticket-secret")
        self.auth_client()

        stored: dict[str, dict[str, object]] = {}

        def _capture_store(ticket: str, payload: dict[str, object]) -> None:
            """拦截票据存储并记录载荷供断言。"""
            stored[ticket] = payload

        with patch("src.apps.node_manager.api.ws_ticket._store_ws_ticket", side_effect=_capture_store):
            resp = self.client.post(
                f"/api/nodes/{node.uuid}/ws-ticket",
                {
                    "kind": "terminal",
                    "cols": 120,
                    "rows": 36,
                    "os_user": "ops",
                    "shell": "/bin/bash",
                },
                format="json",
            )

        self.assertEqual(resp.status_code, 200)
        body = resp.json()["data"]
        ticket = body["ticket"]
        self.assertIn(ticket, body["ws_url"])
        ticket_data = stored[ticket]
        self.assertNotIn("allow_pivot", ticket_data)
        term_cfg = ticket_data["terminal"]
        self.assertEqual(term_cfg["os_user"], "ops")
        self.assertEqual(term_cfg["shell"], "/bin/bash")
        self.assertEqual(term_cfg["cols"], 120)
        self.assertEqual(term_cfg["rows"], 36)
        self.assertNotIn("host", term_cfg)
        self.assertNotIn("port", term_cfg)
        self.assertNotIn("password_encrypted", term_cfg)
