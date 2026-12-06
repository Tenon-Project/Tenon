"""安全加固补充回归（审查回单 P1-1 / P2-6~P2-9）。

覆盖此前缺失的回归面：
- M-2：登录失败计数原子自增（并发不丢计数）。
- M-1：WebSocket 二进制帧 await、空文本、非对象 JSON。
- M-3：refresh 单次使用（jti 不匹配与空 jti 均按失效处理）。
- M-4：HMAC 拒绝 NaN/Inf 时间戳与非对象签名载荷。
- M-6：step-up redirect_uri 的 IPv6 回环与带端口同源。
- H-7：ws_ticket 握手 60s 窗口与 access_exp 连接寿命。
- LOW：非 DEBUG 隐藏 /api/schema、环境检查需 changeSettings。
- M-7：轮询 SSE 按上下文选择异步/同步迭代器。
- C-1：普通管理员不能修改超管密码/邮箱/二次验证/设备上限。
"""
import asyncio
import json
import math
import threading
import time
from types import MappingProxyType, SimpleNamespace

import pytest
from django.core.cache import cache
from django.test import override_settings

from src.tests.security.fixtures import create_security_fixtures


def _fake_request(user, validated=None, query=None):
    return SimpleNamespace(
        jwt_payload=None,
        principal=SimpleNamespace(user_id=user.id),
        validated_data=validated or {},
        validated_query_params=query or {},
        query_params=query or {},
        GET=query or {},
        META={},
    )


# --------------------------------------------------------------------- M-2


@pytest.mark.security
class TestLoginFailureCounterAtomicity:
    """登录失败计数必须原子推进（并发爆破不能击穿限速）。"""

    def setup_method(self):
        cache.clear()

    def test_concurrent_increments_are_not_lost(self):
        from src.apps.core.captcha.auth_hooks import get_login_failure_count, record_login_failure

        rounds = 32
        threads: list[threading.Thread] = []

        def _hit():
            record_login_failure("10.0.0.9", "bruteforce", 300)

        for _ in range(rounds):
            thread = threading.Thread(target=_hit)
            threads.append(thread)
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        assert get_login_failure_count("10.0.0.9", "bruteforce") == rounds

    def test_ip_dimension_counter_is_atomic(self):
        from src.apps.core.captcha.auth_hooks import record_login_ip_failure
        from src.util.cache_keys import CACHE_KEY_USER_TEMP_LIMIT

        rounds = 16
        threads = [threading.Thread(target=lambda: record_login_ip_failure("10.0.0.10", 300)) for _ in range(rounds)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()

        assert int(cache.get(f"{CACHE_KEY_USER_TEMP_LIMIT}_10.0.0.10") or 0) == rounds


# --------------------------------------------------------------------- M-1


def _consumer():
    from Tenon.consumers.AsyncConsumer import AsyncBaseConsumer

    class _DummyConsumer(AsyncBaseConsumer):
        actions = MappingProxyType({})

        def __init__(self):
            self.scope = {}
            self.sent: list[dict] = []
            self.closed: list[int] = []
            self.bytes_handled: list[bytes] = []

        async def connect(self):
            return None

        async def disconnect(self, close_code):
            return None

        async def send(self, data=None, **kwargs):
            self.sent.append(json.loads(data))

        async def close(self, code=1000, **kwargs):
            self.closed.append(code)

        async def handle_bytes_data(self, data):
            self.bytes_handled.append(bytes(data))

    return _DummyConsumer()


@pytest.mark.security
class TestAsyncConsumerFrameHandling:
    """M-1：二进制帧必须真正等待处理，异常载荷不崩溃。"""

    def test_binary_frame_is_awaited_and_handled(self):
        consumer = _consumer()

        asyncio.run(consumer._receive_authenticated(bytes_data=b"\x00\x01binary"))

        assert consumer.bytes_handled == [b"\x00\x01binary"]

    def test_empty_text_frame_returns_without_crash(self):
        consumer = _consumer()

        asyncio.run(consumer._receive_authenticated(text_data=""))

        assert consumer.sent == []
        assert consumer.bytes_handled == []

    def test_non_object_json_payload_is_rejected(self):
        consumer = _consumer()

        asyncio.run(consumer._receive_authenticated(text_data="[1, 2, 3]"))

        assert consumer.sent == [{"action": "error:invalid_action", "data": {}}]

    def test_scalar_json_payload_is_rejected(self):
        consumer = _consumer()

        asyncio.run(consumer._receive_authenticated(text_data="123"))

        assert consumer.sent == [{"action": "error:invalid_action", "data": {}}]


# --------------------------------------------------------------------- M-3


@pytest.mark.security
@pytest.mark.django_db
class TestRefreshTokenSingleUse:
    """refresh token 严格单次使用：jti 不匹配或为空一律失效。"""

    def setup_method(self):
        users, _ = create_security_fixtures()
        self.user = users["sec_ordinary_user"]
        self.session_id = "3f1b7c62-6a0f-4f16-9d5b-1c2e3f4a5b6c"
        cache.clear()

    def _create_device(self, refresh_jti: str):
        from src.apps.auth.models import UserLoginDevice

        return UserLoginDevice.objects.create(
            user=self.user,
            session_id=str(self.session_id),
            device_name="test-device",
            user_agent="pytest",
            login_ip="127.0.0.1",
            access_jti="access-old",
            refresh_jti=refresh_jti,
        )

    def test_mismatched_refresh_jti_is_blacklisted(self):
        from src.apps.auth.services.login_devices import rotate_login_device_tokens
        from src.util.jwtUtils import TokenBlacklisted

        self._create_device("refresh-current")

        with pytest.raises(TokenBlacklisted):
            rotate_login_device_tokens(
                session_id=str(self.session_id),
                user_id=self.user.id,
                access_jti="access-new",
                refresh_jti="refresh-new",
                expected_refresh_jti="refresh-stale",
            )

    def test_empty_session_refresh_jti_is_fail_closed(self):
        from src.apps.auth.services.login_devices import rotate_login_device_tokens
        from src.util.jwtUtils import TokenBlacklisted

        self._create_device("")

        with pytest.raises(TokenBlacklisted):
            rotate_login_device_tokens(
                session_id=str(self.session_id),
                user_id=self.user.id,
                access_jti="access-new",
                refresh_jti="refresh-new",
                expected_refresh_jti="refresh-anything",
            )

    def test_matching_refresh_jti_rotates(self):
        from src.apps.auth.models import UserLoginDevice
        from src.apps.auth.services.login_devices import rotate_login_device_tokens

        self._create_device("refresh-current")

        rotate_login_device_tokens(
            session_id=str(self.session_id),
            user_id=self.user.id,
            access_jti="access-new",
            refresh_jti="refresh-new",
            expected_refresh_jti="refresh-current",
        )

        device = UserLoginDevice.objects.get(session_id=str(self.session_id))
        assert device.refresh_jti == "refresh-new"
        assert device.access_jti == "access-new"


# --------------------------------------------------------------------- M-4


@pytest.mark.security
class TestSignatureInputValidation:
    """HMAC 校验拒绝 NaN/Inf 时间戳与非对象签名载荷。"""

    def test_nan_timestamp_is_rejected(self):
        from src.util.signUtil import generate_signature, verify_signature

        payload = {"command": "ls"}
        sign_data = generate_signature("token", "node:exec", payload)
        sign_data["timestamp"] = "nan"

        assert verify_signature("token", "node:exec", payload, sign_data) is False

    def test_infinite_timestamp_is_rejected(self):
        from src.util.signUtil import generate_signature, verify_signature

        payload = {"command": "ls"}
        sign_data = generate_signature("token", "node:exec", payload)
        sign_data["timestamp"] = "inf"

        assert verify_signature("token", "node:exec", payload, sign_data) is False

    def test_non_dict_sign_data_is_rejected(self):
        from src.util.signUtil import verify_signature

        assert verify_signature("token", "node:exec", {"a": 1}, "not-a-dict") is False
        assert verify_signature("token", "node:exec", {"a": 1}, None) is False

    def test_non_string_nonce_and_signature_are_rejected(self):
        from src.util.signUtil import generate_signature, verify_signature

        payload = {"command": "ls"}
        sign_data = generate_signature("token", "node:exec", payload)
        sign_data["nonce"] = 12345
        assert verify_signature("token", "node:exec", payload, sign_data) is False

        sign_data = generate_signature("token", "node:exec", payload)
        sign_data["signature"] = b"bytes"
        assert verify_signature("token", "node:exec", payload, sign_data) is False


# --------------------------------------------------------------------- M-6


@pytest.mark.security
class TestStepUpRedirectUri:
    """step-up redirect_uri 允许 IPv6 回环与带端口同源回调。"""

    def test_ipv6_loopback_is_allowed(self):
        from src.apps.core.api_key.api.oauth import _is_allowed_redirect_uri

        request = SimpleNamespace(get_host=lambda: "panel.example.com")
        assert _is_allowed_redirect_uri("http://[::1]:8080/callback", request) is True

    def test_same_host_with_port_is_allowed(self):
        from src.apps.core.api_key.api.oauth import _is_allowed_redirect_uri

        request = SimpleNamespace(get_host=lambda: "panel.example.com:8443")
        assert _is_allowed_redirect_uri("https://panel.example.com:8443/cb", request) is True

    def test_foreign_host_is_rejected(self):
        from src.apps.core.api_key.api.oauth import _is_allowed_redirect_uri

        request = SimpleNamespace(get_host=lambda: "panel.example.com")
        assert _is_allowed_redirect_uri("https://evil.example.net/cb", request) is False


# --------------------------------------------------------------------- H-7


def _ws_scope(query_string: bytes = b"") -> dict:
    return {
        "type": "websocket",
        "path": "/ws/node/node_control/node-1/",
        "query_string": query_string,
        "headers": [(b"user-agent", b"pytest")],
        "client": ["127.0.0.1", 0],
        "url_route": {"kwargs": {"node_uuid": "node-1"}},
    }


@pytest.mark.security
class TestWsTicketHandshakeWindow:
    """ws_ticket 握手 60s 兑换窗口与 access_exp 连接寿命分层。"""

    def _run(self, ticket_payload: dict):
        from unittest.mock import AsyncMock, patch

        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware

        inner = AsyncMock()
        sent: list[dict] = []

        async def fake_send(msg):
            sent.append(msg)

        def _fake_db_sync(fn, *args, **kwargs):
            name = getattr(fn, "__name__", "")

            async def _call(*_args, **_kwargs):
                if "consume_ws_ticket" in name:
                    return ticket_payload
                if name == "_check_user_disabled":
                    return False
                if name == "<lambda>":
                    # 登录设备存活检查（refresh 里的 UserLoginDevice.exists()）。
                    return True
                if "build_principal_from_payload" in name:
                    return SimpleNamespace()
                return None

            return _call

        scope = _ws_scope(b"ws_ticket=fresh-ticket")

        async def _run_middleware():
            with patch(
                "src.middleware.JWTWebSocketMiddleware.database_sync_to_async",
                side_effect=_fake_db_sync,
            ), patch("src.middleware.JWTWebSocketMiddleware.build_principal_from_payload") as build_p:
                build_p.return_value = SimpleNamespace()
                middleware = JWTAuthMiddleware(inner)
                await middleware(scope, lambda: None, fake_send)
            return scope

        return asyncio.run(_run_middleware()), inner, sent

    def test_expired_ticket_is_rejected_at_handshake(self):
        expired_payload = {
            "user_id": 7,
            "username": "ticket-user",
            "is_node": False,
            "purpose": "general",
            "path": "/ws/node/node_control/node-1/",
            "issued_at": time.time() - 120,
            "access_exp": time.time() + 3600,
        }

        _scope, inner, sent = self._run(expired_payload)

        inner.assert_not_called()
        assert sent == [{"type": "websocket.close", "code": 4001}]

    def test_fresh_ticket_uses_access_exp_for_connection_lifetime(self):
        access_exp = time.time() + 7200
        fresh_payload = {
            "user_id": 7,
            "username": "ticket-user",
            "is_node": False,
            "purpose": "general",
            "path": "/ws/node/node_control/node-1/",
            "issued_at": time.time(),
            "access_exp": access_exp,
            "auth_session_id": "session-1",
        }

        scope, inner, sent = self._run(fresh_payload)

        inner.assert_called_once()
        assert sent == []
        payload = scope["jwt_payload"]
        assert math.isclose(payload.exp, access_exp, rel_tol=1e-6)
        assert payload.session_id == "session-1"


async def _async_value(value):
    return value


# --------------------------------------------------------------------- LOW


@pytest.mark.security
@pytest.mark.django_db
class TestLowSeverityEndpointHardening:
    """非 DEBUG 隐藏接口文档；环境检查需 changeSettings。"""

    def setup_method(self):
        users, _ = create_security_fixtures()
        self.users = users
        cache.clear()

    @override_settings(DEBUG=False)
    def test_schema_and_docs_hidden_without_debug(self):
        from django.test import Client

        client = Client()
        assert client.get("/api/schema").status_code == 404
        assert client.get("/api/schema/").status_code == 404
        assert client.get("/api/docs/").status_code == 404

    def test_environment_check_requires_change_settings(self):
        from rest_framework.test import APIClient

        from src.util.jwtUtils import generate_access_token

        client = APIClient()
        ordinary = self.users["sec_ordinary_user"]
        client.credentials(
            HTTP_AUTHORIZATION=f"Bearer {generate_access_token(ordinary.id, ordinary.userName)}"
        )
        assert client.get("/api/settings/environment/check").status_code == 403

        admin = self.users["sec_super_admin"]
        client.credentials(
            HTTP_AUTHORIZATION=f"Bearer {generate_access_token(admin.id, admin.userName)}"
        )
        assert client.get("/api/settings/environment/check").status_code == 200


# --------------------------------------------------------------------- M-7


@pytest.mark.security
@pytest.mark.django_db
class TestPollingSseContextSelection:
    """轮询 SSE 依据上下文选择异步/同步迭代器。"""

    def test_asgi_request_gets_async_iterator(self):
        from src.util.sse_stream import SSEPollResult, polling_sse_response

        def producer() -> SSEPollResult:
            return SSEPollResult(events=(("progress", {"ok": True}),), done=True)

        response = polling_sse_response(
            producer,
            request=SimpleNamespace(scope={"type": "http"}),
        )

        assert response.is_async is True

    def test_sync_context_gets_blocking_iterator(self):
        from src.util.sse_stream import SSEPollResult, polling_sse_response

        def producer() -> SSEPollResult:
            return SSEPollResult(events=(("progress", {"ok": True}),), done=True)

        response = polling_sse_response(producer, request=None)

        assert response.is_async is False
        chunks = [chunk.decode("utf-8") if isinstance(chunk, bytes) else chunk for chunk in response.streaming_content]
        body = "".join(chunks)
        assert "event: progress" in body

    def test_sync_context_timeout_event(self):
        from src.util.sse_stream import SSEPollResult, polling_sse_response

        def producer() -> SSEPollResult:
            return SSEPollResult(events=(), done=False)

        response = polling_sse_response(
            producer,
            request=None,
            interval_seconds=0.001,
            max_duration_seconds=0,
        )

        body = b"".join(
            chunk if isinstance(chunk, bytes) else chunk.encode("utf-8")
            for chunk in response.streaming_content
        ).decode("utf-8")
        assert "event: timeout" in body


# --------------------------------------------------------------------- C-1


@pytest.mark.security
@pytest.mark.django_db
class TestHigherPrivilegeCredentialGuard:
    """普通管理员不能修改超管/更高权限账户的密码、邮箱、2FA 与设备上限。"""

    def setup_method(self):
        users, groups = create_security_fixtures()
        self.users = users
        self.groups = groups
        cache.clear()

    def test_cannot_change_higher_privilege_password(self, monkeypatch):
        from src.apps.user_manager.api import user_manager

        monkeypatch.setattr(
            user_manager, "read_transport_password", lambda *a, **kw: "NewPass@123"
        )
        limited_admin = self.users["sec_admin_limited"]
        super_admin = self.users["sec_super_admin"]

        response = user_manager.setUserInfo.__wrapped__(
            _fake_request(limited_admin, {"data": {"password": "NewPass@123"}}),
            user_id=super_admin.id,
        )

        assert response.status_code == 403, response.data
        assert response.data["code"] == "PERMISSION_ESCALATION_DENIED"

    def test_cannot_change_higher_privilege_email(self):
        from src.apps.user_manager.api import user_manager

        limited_admin = self.users["sec_admin_limited"]
        super_admin = self.users["sec_super_admin"]

        response = user_manager.setUserInfo.__wrapped__(
            _fake_request(limited_admin, {"data": {"email": "attacker@test.local"}}),
            user_id=super_admin.id,
        )

        assert response.status_code == 403, response.data
        super_admin.refresh_from_db()
        assert super_admin.email != "attacker@test.local"

    def test_cannot_reset_higher_privilege_two_factor(self, monkeypatch):
        from src.apps.user_manager.api import user_manager

        monkeypatch.setattr(user_manager, "verify_two_factor_for_request", lambda *a, **kw: True)
        limited_admin = self.users["sec_admin_limited"]
        super_admin = self.users["sec_super_admin"]

        response = user_manager.resetUserTwoFactor.__wrapped__(
            _fake_request(limited_admin, {"code": "123456"}),
            user_id=super_admin.id,
        )

        assert response.status_code == 403, response.data
        assert response.data["code"] == "PERMISSION_ESCALATION_DENIED"

    def test_cannot_shrink_higher_privilege_device_limit(self):
        from src.apps.user_manager.api import user_manager

        limited_admin = self.users["sec_admin_limited"]
        super_admin = self.users["sec_super_admin"]
        super_admin.maxLoginDevices = 5
        super_admin.save(update_fields=["maxLoginDevices"])

        response = user_manager.setUserInfo.__wrapped__(
            _fake_request(limited_admin, {"data": {"maxLoginDevices": 1}}),
            user_id=super_admin.id,
        )

        assert response.status_code == 403, response.data
        super_admin.refresh_from_db()
        assert super_admin.maxLoginDevices == 5
