"""WebSocket 安全测试 — 验证签名、权限、Origin 校验。"""
import asyncio
import json
import time
import pytest
from unittest.mock import AsyncMock
from django.test import TestCase, override_settings

from src.util.signUtil import generate_signature, verify_signature, needs_signature, ALLOWED_TIME_DRIFT
from src.util.jwtUtils import verify_token
from Tenon.consumers.AsyncConsumer import AsyncBaseConsumer


@pytest.mark.security
@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
)
class WebSocketSecurityTest(TestCase):
    """WebSocket 安全基础测试"""

    def setUp(self):
        """准备签名测试所需的 token、动作与载荷。"""
        self.test_token = "test_node_token_secret_12345"
        self.test_action = "execute:run_shell"
        self.test_payload = {"command": "ls -la"}

    @pytest.mark.django_db
    def test_unauthenticated_connection_rejected(self):
        """无效 token 被 verify_token 拒绝"""
        with self.assertRaises(Exception):
            verify_token("invalid_token_string", token_type="access")

    def test_missing_node_route_fails_fast_offline(self):
        """节点路由缺失时应快速失败并返回 NODE_OFFLINE。"""
        from src.apps.core.realtime.gateway_client import GatewayGrpcClient, GatewayRpcError

        client = GatewayGrpcClient(fallback_addr="")
        with self.assertRaises(GatewayRpcError) as ctx:
            asyncio.run(client.resolve_gateway_addr("missing-node-uuid"))
        self.assertEqual(ctx.exception.code, "NODE_OFFLINE")

    @pytest.mark.django_db
    def test_critical_action_requires_signature(self):
        """关键动作 needs_signature 返回 True"""
        critical_actions = [
            "execute:run_shell", "terminal:create_session", "terminal:input",
            "file_manager:list", "docker:container:create", "task:add",
            "node:close", "process_list:kill",
        ]
        for action in critical_actions:
            self.assertTrue(needs_signature(action), f"{action} should need signature")

    @pytest.mark.django_db
    def test_non_critical_action_does_not_need_signature(self):
        """非关键动作不需要签名"""
        non_critical = ["node:heartbeat", "node:upload_running_data", "ping"]
        for action in non_critical:
            self.assertFalse(needs_signature(action), f"{action} should NOT need signature")

    @pytest.mark.django_db
    def test_valid_signature_accepted(self):
        """合法签名通过验证"""
        sign_data = generate_signature(self.test_token, self.test_action, self.test_payload)
        result = verify_signature(
            self.test_token, self.test_action, self.test_payload, sign_data
        )
        self.assertTrue(result)

    @pytest.mark.django_db
    def test_invalid_signature_rejected(self):
        """无效签名被拒绝"""
        sign_data = generate_signature(self.test_token, self.test_action, self.test_payload)
        sign_data["signature"] = "tampered_signature_value"
        result = verify_signature(
            self.test_token, self.test_action, self.test_payload, sign_data
        )
        self.assertFalse(result)

    @pytest.mark.django_db
    def test_expired_timestamp_rejected(self):
        """过期时间戳被拒绝"""
        sign_data = generate_signature(self.test_token, self.test_action, self.test_payload)
        sign_data["timestamp"] = str(time.time() - ALLOWED_TIME_DRIFT - 100)
        result = verify_signature(
            self.test_token, self.test_action, self.test_payload, sign_data
        )
        self.assertFalse(result)

    @pytest.mark.django_db
    def test_nonce_replay_rejected(self):
        """nonce 重放被拒绝（带 nonce_scope）"""
        sign_data = generate_signature(self.test_token, self.test_action, self.test_payload)
        result1 = verify_signature(
            self.test_token, self.test_action, self.test_payload, sign_data,
            nonce_scope="test_scope",
        )
        self.assertTrue(result1)
        result2 = verify_signature(
            self.test_token, self.test_action, self.test_payload, sign_data,
            nonce_scope="test_scope",
        )
        self.assertFalse(result2)

    @pytest.mark.django_db
    def test_wrong_token_rejected(self):
        """错误的 token 生成的签名被拒绝"""
        sign_data = generate_signature(self.test_token, self.test_action, self.test_payload)
        wrong_token = "wrong_token_value"
        result = verify_signature(
            wrong_token, self.test_action, self.test_payload, sign_data
        )
        self.assertFalse(result)

    @pytest.mark.django_db
    def test_tampered_payload_rejected(self):
        """篡改 payload 后签名被拒绝"""
        sign_data = generate_signature(self.test_token, self.test_action, self.test_payload)
        tampered_payload = {"command": "rm -rf /"}
        result = verify_signature(
            self.test_token, self.test_action, tampered_payload, sign_data
        )
        self.assertFalse(result)

    @pytest.mark.django_db
    def test_consumer_rejects_unsigned_critical_action(self):
        """启用签名校验的 consumer 必须拒绝未签名关键动作。"""
        called = {"value": False}

        async def handler(consumer, payload):
            """记录动作处理器是否被触达。"""
            called["value"] = True

        class SignedConsumer(AsyncBaseConsumer):
            """启用入站签名校验的最小 consumer 实现。"""

            actions = {"terminal:input": handler}
            verify_incoming_signatures = True

            def __init__(self):
                """初始化连接作用域与发送缓冲区。"""
                super().__init__()
                self.scope = {"client": ("127.0.0.1", 12345), "node_uuid": "node-a"}
                self.sent = []

            async def send(self, text_data=None, bytes_data=None, close=False):
                """缓存下行消息用于断言。"""
                self.sent.append(text_data)

            async def connect(self):
                """连接回调占位实现。"""
                pass

            async def disconnect(self, close_code):
                """断开回调占位实现。"""
                pass

        consumer = SignedConsumer()
        asyncio.run(consumer.receive(text_data=json.dumps({
            "action": "terminal:input",
            "data": "whoami",
        })))

        self.assertFalse(called["value"])
        response = json.loads(consumer.sent[0])
        self.assertEqual(response["action"], "error:signature_required")
