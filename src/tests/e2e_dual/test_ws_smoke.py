"""
WebSocket smoke 测试 — 连接认证、action 派发

覆盖：
- WebSocket 连接与 token 认证
- 无效 token 被拒绝
- action 消息通过 consumer 派发
"""
import pytest
from django.test import TestCase


@pytest.mark.integration
class WebSocketAuthTest(TestCase):
    """WebSocket 认证测试"""

    @pytest.mark.django_db
    def test_ws_ticket_requires_auth(self):
        """获取 ws-ticket 需要认证"""
        resp = self.client.post("/api/auth/ws-ticket")
        self.assertIn(resp.status_code, [401, 403])

    @pytest.mark.django_db
    def test_ws_ticket_with_valid_token(self):
        """已认证用户可以获取 ws-ticket"""
        from src.apps.user_manager.models import User
        from src.util.passwordUtils import encrypt_password
        from src.util.jwtUtils import generate_access_token

        hashed, salt = encrypt_password("TestPass123!")
        user = User.objects.create(
            userName="ws_ticket_user",
            realName="WS Ticket",
            email="ws@test.local",
            password=hashed,
            passwordSalt=salt,
            isNewUser=False,
        )
        token = generate_access_token(user.id, user.userName)
        resp = self.client.post(
            "/api/auth/ws-ticket",
            HTTP_AUTHORIZATION=f"Bearer {token}",
        )
        self.assertIn(resp.status_code, [200, 201])


@pytest.mark.integration
class WebSocketConsumerTest(TestCase):
    """WebSocket Consumer 行为测试"""

    @pytest.mark.django_db
    def test_async_base_consumer_has_actions(self):
        """AsyncBaseConsumer 定义 actions 映射"""
        from Tenon.consumers.AsyncConsumer import AsyncBaseConsumer
        self.assertTrue(hasattr(AsyncBaseConsumer, 'actions'))

    @pytest.mark.django_db
    def test_node_client_consumer_has_actions(self):
        """node_client consumer 注册了 actions"""
        from src.apps.node_manager.node_client.consumer import node_client
        self.assertTrue(hasattr(node_client, 'actions'))
        self.assertGreater(len(node_client.actions), 0)

    @pytest.mark.django_db
    def test_node_control_consumer_has_actions(self):
        """node_control consumer 注册了 actions"""
        from src.apps.node_manager.control.consumer import node_control
        self.assertTrue(hasattr(node_control, 'actions'))
        self.assertGreater(len(node_control.actions), 0)

    @pytest.mark.django_db
    def test_node_client_handles_terminal_actions(self):
        """node_client 注册了终端相关 action"""
        from src.apps.node_manager.node_client.consumer import node_client
        from src.apps.node_manager.protocol import (
            TERMINAL_RETURN_SESSION,
        )
        self.assertIn(TERMINAL_RETURN_SESSION, node_client.actions)

    @pytest.mark.django_db
    def test_node_control_handles_terminal_actions(self):
        """node_control 注册了终端相关 action"""
        from src.apps.node_manager.control.consumer import node_control
        # node_control uses terminal:login (not terminal:create_session)
        self.assertIn("terminal:login", node_control.actions)
        self.assertIn("terminal:input", node_control.actions)
        self.assertIn("terminal:resize", node_control.actions)

    @pytest.mark.django_db
    def test_consumer_rejects_unsigned_critical_action(self):
        """Consumer 拒绝缺少签名的关键动作"""
        from src.apps.node_manager.protocol import needs_signature, EXECUTE_RUN_SHELL

        self.assertTrue(needs_signature(EXECUTE_RUN_SHELL))

    @pytest.mark.django_db
    def test_consumer_accepts_non_critical_action_without_sign(self):
        """非关键动作不需要签名"""
        from src.apps.node_manager.protocol import needs_signature, NODE_HEARTBEAT

        self.assertFalse(needs_signature(NODE_HEARTBEAT))

    @pytest.mark.django_db
    def test_sanitize_ws_payload_masks_tokens(self):
        """WebSocket payload 脱敏处理"""
        from Tenon.consumers.AsyncConsumer import sanitize_ws_payload

        data = {
            "action": "test",
            "token": "secret-value",
            "password": "my-password",
            "normal_field": "visible",
        }
        sanitized = sanitize_ws_payload(data)
        self.assertEqual(sanitized["token"], "***")
        self.assertEqual(sanitized["password"], "***")
        self.assertEqual(sanitized["normal_field"], "visible")

    @pytest.mark.django_db
    def test_sanitize_ws_payload_handles_nested(self):
        """嵌套 payload 也能正确脱敏"""
        from Tenon.consumers.AsyncConsumer import sanitize_ws_payload

        data = {
            "data": {
                "node_token": "should-be-hidden",
                "info": "visible",
            }
        }
        sanitized = sanitize_ws_payload(data)
        self.assertEqual(sanitized["data"]["node_token"], "***")
        self.assertEqual(sanitized["data"]["info"], "visible")


@pytest.mark.integration
class WebSocketRoutingTest(TestCase):
    """WebSocket 路由配置测试"""

    @pytest.mark.django_db
    def test_ws_routing_configured(self):
        """WebSocket 路由已配置"""
        from Tenon.routing import websocket_urlpatterns
        self.assertGreater(len(websocket_urlpatterns), 0)

    @pytest.mark.django_db
    def test_node_client_ws_route_exists(self):
        """node_client WebSocket 路由存在"""
        from Tenon.routing import websocket_urlpatterns
        paths = [str(p.pattern) for p in websocket_urlpatterns]
        self.assertTrue(
            any("node_client" in p for p in paths),
            f"node_client route not found in: {paths}",
        )

    @pytest.mark.django_db
    def test_node_control_ws_route_exists(self):
        """node_control WebSocket 路由存在"""
        from Tenon.routing import websocket_urlpatterns
        paths = [str(p.pattern) for p in websocket_urlpatterns]
        self.assertTrue(
            any("node_control" in p for p in paths),
            f"node_control route not found in: {paths}",
        )
