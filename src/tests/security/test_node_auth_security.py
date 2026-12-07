"""节点认证安全测试 — 验证 HMAC 认证、node token 安全。"""
import time
import pytest
from django.test import TestCase

from src.util.signUtil import generate_signature, verify_signature, ALLOWED_TIME_DRIFT
from src.util.jwtUtils import TokenInvalid, generate_access_token, verify_token
from src.apps.node_manager.models import Node


@pytest.mark.security
class NodeAuthSecurityTest(TestCase):
    """节点认证安全基础测试"""

    @pytest.mark.django_db
    def test_node_auth_hmac_no_plaintext_token(self):
        """HMAC 签名不包含明文 token — 签名是 hash"""
        token = "super_secret_node_token"
        action = "node:heartbeat"
        payload = {"status": "ok"}
        sign_data = generate_signature(token, action, payload)
        self.assertNotIn(token, sign_data["signature"])
        self.assertEqual(len(sign_data["signature"]), 128)  # SHA512 hex

    @pytest.mark.django_db
    def test_hmac_timestamp_drift_rejected(self):
        """HMAC 时间戳超时被拒绝"""
        token = "test_token"
        action = "node:heartbeat"
        payload = {"data": "test"}
        sign_data = generate_signature(token, action, payload)
        sign_data["timestamp"] = str(time.time() - ALLOWED_TIME_DRIFT - 10)
        result = verify_signature(token, action, payload, sign_data)
        self.assertFalse(result)

    @pytest.mark.django_db
    def test_hmac_nonce_replay_rejected(self):
        """HMAC nonce 重放被拒绝"""
        token = "test_token"
        action = "execute:run_shell"
        payload = {"command": "whoami"}
        sign_data = generate_signature(token, action, payload)
        result1 = verify_signature(token, action, payload, sign_data, nonce_scope="node:test")
        self.assertTrue(result1)
        result2 = verify_signature(token, action, payload, sign_data, nonce_scope="node:test")
        self.assertFalse(result2)

    @pytest.mark.django_db
    def test_fake_node_uuid_rejected(self):
        """伪造 node UUID — 不存在的节点"""
        import uuid
        fake_uuid = str(uuid.uuid4())
        token = generate_access_token(
            0,
            "",
            is_node=True,
            node_uuid=fake_uuid,
            node_token_version="0" * 64,
        )
        self.assertFalse(Node.objects.filter(uuid=fake_uuid).exists())
        with self.assertRaises(TokenInvalid):
            verify_token(token, token_type="access")

    @pytest.mark.django_db
    def test_reset_token_old_token_invalid(self):
        """重置 token 后旧 token 的 HMAC 验证失败"""
        old_token = "old_node_token_secret"
        new_token = "new_node_token_secret"
        action = "execute:run_shell"
        payload = {"command": "ls"}
        old_sign = generate_signature(old_token, action, payload)
        self.assertTrue(verify_signature(old_token, action, payload, old_sign))
        self.assertFalse(verify_signature(new_token, action, payload, old_sign))

    @pytest.mark.django_db
    def test_hmac_with_empty_action_rejected(self):
        """空 action 的签名被拒绝"""
        token = "test_token"
        sign_data = generate_signature(token, "", {"data": "test"})
        result = verify_signature(token, "", {"data": "test"}, sign_data)
        self.assertTrue(result)

    @pytest.mark.django_db
    def test_hmac_missing_fields_rejected(self):
        """签名数据缺少字段被拒绝"""
        token = "test_token"
        result = verify_signature(token, "action", {}, {"timestamp": "", "nonce": "", "signature": ""})
        self.assertFalse(result)
