"""Go Gateway WS 票据签发、权限隔离与 SSH 凭据边界测试。"""
from __future__ import annotations

from unittest.mock import patch

from django.test import override_settings

from src.apps.core.crypto.password_kem import encrypt_password_envelope
from src.apps.core.crypto.symmetric import decrypt_ephemeral_token
from src.apps.node_manager.utils.nodeUtil import save_node_token_secret
from src.tests.base import BaseTestCase
from src.util.jwtUtils import generate_access_token


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)
class TerminalWsTicketBoundaryTests(BaseTestCase):
    """验证 /api/nodes/<uuid>/ws-ticket 权限校验、SSRF 阻断与凭证再加密边界。"""

    def test_live_ticket_requires_node_view_permission(self) -> None:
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

    def test_terminal_ticket_requires_terminal_permission_and_pivot_permission(self) -> None:
        node = self.create_node("ws-ticket-term")
        role = self.create_role("term-only-role", permissions=["node.view", "node.terminal.connect"])
        term_user = self.create_user("term-only-user", permission_group=role)
        self.auth_client(generate_access_token(term_user.id, term_user.userName))

        # 非本地 SSH 目标无 node.terminal.pivot 权限时应拒绝
        resp = self.client.post(
            f"/api/nodes/{node.uuid}/ws-ticket",
            {"kind": "terminal", "host": "10.0.0.50", "port": 22, "username": "root"},
            format="json",
        )
        self.assertEqual(resp.status_code, 403)

    def test_terminal_ticket_issues_sealed_password_for_local_ssh(self) -> None:
        node = self.create_node("ws-ticket-ok")
        save_node_token_secret(node, "node-ticket-secret")
        self.auth_client()

        stored: dict[str, dict[str, object]] = {}

        def _capture_store(ticket: str, payload: dict[str, object]) -> None:
            stored[ticket] = payload

        encrypted = encrypt_password_envelope("ssh-secret-pw")
        with patch("src.apps.node_manager.api.ws_ticket._store_ws_ticket", side_effect=_capture_store):
            resp = self.client.post(
                f"/api/nodes/{node.uuid}/ws-ticket",
                {
                    "kind": "terminal",
                    "host": "127.0.0.1",
                    "port": 22,
                    "username": "ops",
                    "encrypted_password": encrypted,
                },
                format="json",
            )

        self.assertEqual(resp.status_code, 200)
        body = resp.json()["data"]
        ticket = body["ticket"]
        self.assertIn(ticket, body["ws_url"])
        ticket_data = stored[ticket]
        self.assertFalse(ticket_data["allow_pivot"])
        sealed = ticket_data["terminal"]["password_encrypted"]
        decrypted = decrypt_ephemeral_token(
            b"node-ticket-secret",
            sealed,
            domain="node_terminal_credential",
            max_age_seconds=45,
        )
        self.assertEqual(decrypted["password"], "ssh-secret-pw")
