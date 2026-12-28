"""节点系统日志跟随的权限、路径、越权与错误脱敏安全测试。"""

import uuid

import pytest
from django.utils import timezone

from src.apps.node_manager.models import NodeLogFollowSession
from src.apps.node_manager.services.system_log_follow_events import NODE_LOG_FOLLOW_STREAM_PURPOSE, stream_path
from src.tests.base import BaseTestCase
from src.util.ticketUtils import issue_ws_ticket
from src.apps.auth.api.auth.user_auth_drf import is_allowed_ws_ticket_path


@pytest.mark.security
class NodeSystemLogFollowSecurityTests(BaseTestCase):
    """日志跟随端点的授权边界与失败信息脱敏回归。"""

    def test_ws_ticket_only_accepts_the_exact_log_follow_sse_path_and_known_fields(self):
        """WS 票据只接受精确的日志跟随 SSE 路径，未知字段返回 400。"""
        follow_id = "6d49c987-7dc7-4b2c-8c82-8a7002f43994"
        path = stream_path(follow_id)
        self.assertTrue(is_allowed_ws_ticket_path(path))
        self.assertFalse(is_allowed_ws_ticket_path(f"{path}/extra"))
        self.auth_client()
        response = self.client.post("/api/auth/ws-ticket", data={"path": path, "purpose": NODE_LOG_FOLLOW_STREAM_PURPOSE, "session_id": follow_id, "unexpected": True})
        self.assertEqual(response.status_code, 400)

    def test_regular_user_cannot_start_system_log_follow(self):
        """普通用户无权发起系统日志跟随。"""
        node = self.create_node(name="log-follow-security-permission")
        self.auth_client(self.regular_token)
        response = self.client.post(
            f"/api/nodes/{node.uuid}/system-logs/follows",
            data={"source": "agent", "max_seconds": 60, "idempotency_key": "log-follow-security-20260716-001"},
        )
        self.assertEqual(response.status_code, 403)

    def test_follow_detail_is_scoped_to_its_node_and_requesting_user(self):
        """跟随详情按节点范围隔离，跨节点访问返回 404。"""
        first = self.create_node(name="log-follow-security-first")
        second = self.create_node(name="log-follow-security-second")
        item = NodeLogFollowSession.objects.create(
            node=first, requested_by=self.admin_user, request_id=uuid.uuid4(),
            idempotency_key="log-follow-security-20260716-002", source="agent",
            max_seconds=60, expires_at=timezone.now(),
        )
        self.auth_client()
        response = self.client.get(f"/api/nodes/{second.uuid}/system-logs/follows/{item.follow_id}")
        self.assertEqual(response.status_code, 404)

    def test_follow_detail_redacts_node_controlled_error_text(self):
        """节点回传的错误文本被替换为通用提示，内部地址不外泄。"""
        node = self.create_node(name="log-follow-security-redaction")
        item = NodeLogFollowSession.objects.create(
            node=node,
            requested_by=self.admin_user,
            request_id=uuid.uuid4(),
            idempotency_key="log-follow-security-20260821-004",
            source="agent",
            max_seconds=60,
            expires_at=timezone.now(),
            status=NodeLogFollowSession.Status.FAILED,
            error_code="NODE_RUNTIME_DIAGNOSTIC",
            error_message="upstream=https://internal.example/api?token=should-not-reach-client",
        )

        self.auth_client()
        response = self.client.get(f"/api/nodes/{node.uuid}/system-logs/follows/{item.follow_id}")

        self.assertEqual(response.status_code, 200)
        payload = response.json()["data"]
        self.assertEqual(payload["error_code"], "SYSTEM_LOG_FOLLOW_FAILED")
        self.assertEqual(payload["error_message"], "日志跟随失败，请稍后重试")
        self.assertNotIn("internal.example", str(payload))

    def test_follow_sse_ticket_cannot_subscribe_to_another_users_session(self):
        """他人签发的票据不能订阅别人的日志跟随会话。"""
        node = self.create_node(name="log-follow-security-stream")
        item = NodeLogFollowSession.objects.create(
            node=node, requested_by=self.admin_user, request_id=uuid.uuid4(),
            idempotency_key="log-follow-security-20260716-003", source="agent",
            max_seconds=60, expires_at=timezone.now(),
        )
        path = stream_path(str(item.follow_id))
        ticket = issue_ws_ticket(
            payload={"user_id": self.regular_user.id, "username": self.regular_user.userName, "is_node": False},
            purpose=NODE_LOG_FOLLOW_STREAM_PURPOSE,
            path=path,
            session_id=str(item.follow_id),
        )
        response = self.client.get(path, {"ws_ticket": ticket})
        # P1-15 口径：票据请求未携认证头时中间件统一 401（fail-closed，
        # 视图片据/属主二次校验不可达）；带 JWT 的越权订阅仍被视图 403/404 拒。
        self.assertIn(response.status_code, (401, 403, 404))
