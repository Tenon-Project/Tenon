"""
WebSocket smoke 测试 — 连接认证、action 派发

覆盖：
- WebSocket 连接与 token 认证
- 无效 token 被拒绝
- action 消息通过 consumer 派发
"""
import pytest
from django.test import TestCase, override_settings


@pytest.mark.integration
@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)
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
    """WebSocket Consumer 与 gRPC 签名策略行为测试"""

    @pytest.mark.django_db
    def test_async_base_consumer_has_actions(self):
        """AsyncBaseConsumer 定义 actions 映射"""
        from Tenon.consumers.AsyncConsumer import AsyncBaseConsumer
        self.assertTrue(hasattr(AsyncBaseConsumer, 'actions'))

    @pytest.mark.django_db
    def test_gateway_event_handlers_registered(self):
        """Go Gateway Redis Stream 事件处理器已注册且不可变"""
        from types import MappingProxyType
        from src.apps.node_manager.workers.gateway_events import GATEWAY_EVENT_HANDLERS

        self.assertIsInstance(GATEWAY_EVENT_HANDLERS, MappingProxyType)
        self.assertIn("terminal.session_created", GATEWAY_EVENT_HANDLERS)
        self.assertIn("terminal.session_closed", GATEWAY_EVENT_HANDLERS)
        self.assertIn("terminal.command_blocked", GATEWAY_EVENT_HANDLERS)

    @pytest.mark.django_db
    def test_critical_rpc_enforces_signing(self):
        """关键命令类 RPC 方法强制要求签名"""
        from src.gen.tenon_proto.method_policy import METHOD_POLICIES

        self.assertTrue(METHOD_POLICIES["/tenon.node.v1.CommandExecutionService/ExecShellSingle"].critical)
        self.assertTrue(METHOD_POLICIES["/tenon.node.v1.CommandExecutionService/RunShell"].critical)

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
    def test_ws_routing_excludes_legacy_node_routes(self):
        """旧 node_client / node_control WebSocket 路由已下线"""
        from Tenon.routing import websocket_urlpatterns
        paths = [str(p.pattern) for p in websocket_urlpatterns]
        self.assertFalse(any("node_client" in p or "node_control" in p for p in paths), f"legacy route left: {paths}")
