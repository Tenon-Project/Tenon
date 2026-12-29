"""JWTAuthMiddleware 分支覆盖测试。

覆盖分支：
1. 有效 token / ws_ticket → 接受连接，scope 注入
2. 无 token → websocket.close code=4001
3. 无效 token（过期/黑名单/无效/类型不匹配）→ websocket.close code=4001
4. Bearer Authorization header 覆盖 query string token
5. 畸形 query string → 不崩溃，无 token → 4001
6. 畸形 Authorization header → 不崩溃
7. 用户被禁用 → websocket.close code=4003
8. 节点连接（is_node=True）→ 跳过禁用检查
9. _check_user_disabled: user_id=None → False
10. _check_user_disabled: 用户不存在 → True
11. _check_user_disabled: 用户禁用 → True
12. _check_user_disabled: 用户未禁用 → False
13. _check_user_disabled: 数据库异常 → 拒绝认证
"""
from unittest.mock import patch, MagicMock, AsyncMock
import time

import pytest

from src.util.jwtUtils import (
    TokenPayload,
    TokenExpired,
    TokenBlacklisted,
    TokenBackendUnavailable,
    TokenInvalid,
    TokenTypeMismatch,
)


def _make_scope(query_string=b"", headers=None, client=None):
    """构造最小可用的 WebSocket 连接 scope，可选注入客户端地址。"""
    scope = {
        "type": "websocket",
        "query_string": query_string,
        "headers": headers or [],
    }
    if client is not None:
        scope["client"] = client
    return scope


def _make_payload(user_id=1, username="testuser", is_node=False,
                  node_uuid=None, session_id=None):
    """构造一个未过期的 access TokenPayload 测试替身。"""
    return TokenPayload(
        jti="test-jti",
        user_id=user_id,
        username=username,
        token_type="access",
        is_node=is_node,
        node_uuid=node_uuid,
        iat=0.0,
        exp=9999999999.0,
        session_id=session_id,
    )


def _make_async_db_wrapper(verify_result=None, verify_exception=None,
                            disabled_result=False, ws_ticket_result=None):
    """构造 database_sync_to_async 替身。"""

    def wrapper(fn):
        """把同步函数包装为异步替身。"""
        async def async_call(*args, **kwargs):
            """按函数名分派到对应替身结果。"""
            fn_name = getattr(fn, "__name__", "")
            if fn_name == "verify_token":
                if verify_exception is not None:
                    raise verify_exception
                return verify_result
            if fn_name == "consume_ws_ticket":
                return ws_ticket_result
            if "check_user_disabled" in fn_name:
                return disabled_result
            return fn(*args, **kwargs)
        return async_call

    return wrapper


class TestGetHeader:
    """_get_header 辅助函数测试。"""

    def test_finds_header(self):
        """按名称命中小写请求头并返回解码后的值。"""
        from src.middleware.JWTWebSocketMiddleware import _get_header
        scope = {"headers": [(b"authorization", b"Bearer abc123")]}
        assert _get_header(scope, b"authorization") == "Bearer abc123"

    def test_header_not_found_returns_empty(self):
        """请求头不存在时返回空串而非抛错。"""
        from src.middleware.JWTWebSocketMiddleware import _get_header
        scope = {"headers": []}
        assert _get_header(scope, b"authorization") == ""

    def test_no_headers_key_returns_empty(self):
        """scope 缺少 headers 键时按空请求头处理。"""
        from src.middleware.JWTWebSocketMiddleware import _get_header
        scope = {}
        assert _get_header(scope, b"authorization") == ""

    def test_case_insensitive_match(self):
        """请求头名称大小写不敏感。"""
        from src.middleware.JWTWebSocketMiddleware import _get_header
        scope = {"headers": [(b"Authorization", b"Bearer abc")]}
        assert _get_header(scope, b"authorization") == "Bearer abc"

    def test_malformed_header_value(self):
        """非法编码的请求头值不得崩溃，且返回值仍是字符串。"""
        from src.middleware.JWTWebSocketMiddleware import _get_header
        scope = {"headers": [(b"authorization", b"\xff\xfe")]}
        result = _get_header(scope, b"authorization")
        assert isinstance(result, str)


class TestCheckUserDisabled:
    """_check_user_disabled 静态方法测试。"""

    def test_none_user_id_returns_false(self):
        """user_id 为空时不做禁用查询，直接判定为未禁用。"""
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
        assert JWTAuthMiddleware._check_user_disabled(None) is False

    def test_nonexistent_user_returns_true(self):
        """用户行不存在时按禁用处理（fail-closed）。"""
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
        with patch("src.apps.user_manager.models.User.objects") as mock_qs:
            mock_qs.filter.return_value.only.return_value.first.return_value = None
            assert JWTAuthMiddleware._check_user_disabled(99999) is True

    def test_disabled_user_returns_true(self):
        """账户已禁用时判定为 True。"""
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
        user = MagicMock()
        user.disable = True
        with patch("src.apps.user_manager.models.User.objects") as mock_qs:
            mock_qs.filter.return_value.only.return_value.first.return_value = user
            assert JWTAuthMiddleware._check_user_disabled(1) is True

    def test_enabled_user_returns_false(self):
        """账户正常时判定为未禁用。"""
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
        user = MagicMock()
        user.disable = False
        with patch("src.apps.user_manager.models.User.objects") as mock_qs:
            mock_qs.filter.return_value.only.return_value.first.return_value = user
            assert JWTAuthMiddleware._check_user_disabled(1) is False

    def test_db_exception_fails_closed(self):
        """数据库查询异常时拒绝连接，不得放行未验证的请求。"""
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
        with patch("src.apps.user_manager.models.User.objects") as mock_qs:
            mock_qs.filter.side_effect = Exception("db error")
            assert JWTAuthMiddleware._check_user_disabled(1) is True


class TestValidTokenAccepts:
    """有效 token → 接受连接。"""

    @pytest.mark.asyncio
    async def test_valid_token_in_query_string(self):
        """query string 中的有效 token 放行，并把身份注入 scope。"""
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
        payload = _make_payload()
        scope = _make_scope(query_string=b"token=valid-token", client=["127.0.0.1", 0])
        scope["headers"] = [(b"user-agent", b"test-agent")]

        inner = AsyncMock()
        sent_messages = []

        async def fake_send(msg):
            """发送哨兵：记录发送的消息。"""
            sent_messages.append(msg)

        with patch("src.middleware.JWTWebSocketMiddleware.database_sync_to_async",
                   side_effect=_make_async_db_wrapper(verify_result=payload, disabled_result=False)), \
             patch("src.middleware.JWTWebSocketMiddleware.build_principal_from_payload") as build_p:
            build_p.return_value = MagicMock()
            middleware = JWTAuthMiddleware(inner)
            await middleware(scope, lambda: None, fake_send)

        inner.assert_called_once()
        assert scope.get("jwt_payload") is payload
        assert scope["user_id"] == 1
        assert scope["username"] == "testuser"
        assert scope["is_node"] is False
        assert len(sent_messages) == 0

    @pytest.mark.asyncio
    async def test_valid_token_in_bearer_header(self):
        """Authorization Bearer 头中的有效 token 同样放行。"""
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
        payload = _make_payload(user_id=2, username="bearer-user")
        scope = _make_scope(
            headers=[(b"authorization", b"Bearer bearer-token")],
            client=["10.0.0.1", 0],
        )

        inner = AsyncMock()

        async def fake_send(msg):
            """发送哨兵：空实现。"""
            pass

        with patch("src.middleware.JWTWebSocketMiddleware.database_sync_to_async",
                   side_effect=_make_async_db_wrapper(verify_result=payload)), \
             patch("src.middleware.JWTWebSocketMiddleware.build_principal_from_payload") as build_p:
            build_p.return_value = MagicMock()
            middleware = JWTAuthMiddleware(inner)
            await middleware(scope, lambda: None, fake_send)

        inner.assert_called_once()
        assert scope["user_id"] == 2

    @pytest.mark.asyncio
    async def test_bearer_header_overrides_query_string(self):
        """同时携带两种凭据时以 Bearer 头优先。"""
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
        payload_bearer = _make_payload(user_id=2, username="bearer-user")

        scope = _make_scope(
            query_string=b"token=qs-token",
            headers=[(b"authorization", b"Bearer bearer-token")],
            client=["127.0.0.1", 0],
        )

        inner = AsyncMock()
        captured_tokens = []

        def make_wrapper(fn):
            """构造数据库同步替身包装器。"""
            async def async_call(*args, **kwargs):
                """按函数名分派到对应替身结果。"""
                fn_name = getattr(fn, "__name__", "")
                if fn_name == "verify_token":
                    captured_tokens.append(args[0] if args else kwargs.get("token"))
                    return payload_bearer
                if "check_user_disabled" in fn_name:
                    return False
                return fn(*args, **kwargs)
            return async_call

        async def fake_send(msg):
            """发送哨兵：空实现。"""
            pass

        with patch("src.middleware.JWTWebSocketMiddleware.database_sync_to_async",
                   side_effect=make_wrapper), \
             patch("src.middleware.JWTWebSocketMiddleware.build_principal_from_payload") as build_p:
            build_p.return_value = MagicMock()
            middleware = JWTAuthMiddleware(inner)
            await middleware(scope, lambda: None, fake_send)

        assert "bearer-token" in captured_tokens
        assert scope["user_id"] == 2

    @pytest.mark.asyncio
    @pytest.mark.parametrize('age,accepted', [(0, True), (120, False)])
    async def test_ws_ticket_expiry_in_query_string(self, age, accepted):
        """ws_ticket 按签发时间判定过期：未过期放行，过期关闭 4001。"""
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware

        ticket_payload = {
            "user_id": 3,
            "username": "ticket-user",
            "is_node": False,
            "purpose": "general",
            "path": "/ws/screen/",
            "issued_at": time.time() - age,
        }
        scope = _make_scope(
            query_string=b"ws_ticket=valid-ticket",
            client=["127.0.0.1", 0],
        )
        scope["path"] = "/ws/screen/"
        scope["headers"] = [(b"user-agent", b"test-agent")]

        inner = AsyncMock()
        sent = []

        async def fake_send(msg):
            """发送哨兵：记录发送的消息。"""
            sent.append(msg)

        with patch("src.middleware.JWTWebSocketMiddleware.database_sync_to_async",
                   side_effect=_make_async_db_wrapper(ws_ticket_result=ticket_payload)), \
             patch("src.middleware.JWTWebSocketMiddleware.build_principal_from_payload") as build_p:
            build_p.return_value = MagicMock()
            middleware = JWTAuthMiddleware(inner)
            await middleware(scope, lambda: None, fake_send)

        if not accepted:
            inner.assert_not_called()
            assert sent == [{"type": "websocket.close", "code": 4001}]
            return
        inner.assert_called_once()
        assert scope["jwt_payload"].token_type == "ws_ticket"
        assert scope["ws_ticket_payload"] is ticket_payload
        assert scope["user_id"] == 3
        assert scope["username"] == "ticket-user"

    @pytest.mark.asyncio
    async def test_ws_ticket_with_wrong_path_closes_4001(self):
        """ws_ticket 与目标路径不匹配时核销失败，关闭 4001。"""
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware

        scope = _make_scope(
            query_string=b"ws_ticket=wrong-path-ticket",
            client=["127.0.0.1", 0],
        )
        scope["path"] = "/ws/screen/"
        inner = AsyncMock()
        sent_messages = []

        async def fake_send(msg):
            """发送哨兵：记录发送的消息。"""
            sent_messages.append(msg)

        with patch("src.middleware.JWTWebSocketMiddleware.database_sync_to_async",
                   side_effect=_make_async_db_wrapper(ws_ticket_result=None)):
            middleware = JWTAuthMiddleware(inner)
            await middleware(scope, lambda: None, fake_send)

        inner.assert_not_called()
        assert sent_messages == [{"type": "websocket.close", "code": 4001}]


class TestNoTokenRejects:
    """无 token → websocket.close code=4001。"""

    @pytest.mark.asyncio
    async def test_no_token_closes_4001(self):
        """完全不带凭据时不下发连接，直接关闭 4001。"""
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
        scope = _make_scope(query_string=b"", headers=[])
        inner = AsyncMock()
        sent_messages = []

        async def fake_send(msg):
            """发送哨兵：记录发送的消息。"""
            sent_messages.append(msg)

        middleware = JWTAuthMiddleware(inner)
        await middleware(scope, lambda: None, fake_send)

        inner.assert_not_called()
        assert len(sent_messages) == 1
        assert sent_messages[0]["type"] == "websocket.close"
        assert sent_messages[0]["code"] == 4001


class TestInvalidTokenRejects:
    """无效 token → websocket.close code=4001。"""

    async def _run_middleware_with_exception(self, exc):
        """让 verify_token 抛出指定异常，返回下游与已发送消息。"""
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
        scope = _make_scope(query_string=b"token=tk", headers=[])
        inner = AsyncMock()
        sent_messages = []

        async def fake_send(msg):
            """发送哨兵：记录发送的消息。"""
            sent_messages.append(msg)

        with patch("src.middleware.JWTWebSocketMiddleware.database_sync_to_async",
                   side_effect=_make_async_db_wrapper(verify_exception=exc)):
            middleware = JWTAuthMiddleware(inner)
            await middleware(scope, lambda: None, fake_send)
        return inner, sent_messages

    @pytest.mark.asyncio
    async def test_expired_token_closes_4001(self):
        """令牌过期关闭 4001。"""
        inner, sent = await self._run_middleware_with_exception(TokenExpired())
        inner.assert_not_called()
        assert sent[0]["code"] == 4001

    @pytest.mark.asyncio
    async def test_blacklisted_token_closes_4001(self):
        """令牌已登出进入黑名单时关闭 4001。"""
        inner, sent = await self._run_middleware_with_exception(TokenBlacklisted())
        inner.assert_not_called()
        assert sent[0]["code"] == 4001

    @pytest.mark.asyncio
    async def test_invalid_token_closes_4001(self):
        """令牌非法时关闭 4001。"""
        inner, sent = await self._run_middleware_with_exception(TokenInvalid("bad"))
        inner.assert_not_called()
        assert sent[0]["code"] == 4001

    @pytest.mark.asyncio
    async def test_type_mismatch_closes_4001(self):
        """令牌类型与场景不匹配时关闭 4001。"""
        inner, sent = await self._run_middleware_with_exception(TokenTypeMismatch())
        inner.assert_not_called()
        assert sent[0]["code"] == 4001

    @pytest.mark.asyncio
    async def test_auth_backend_outage_closes_4013(self):
        """认证后端不可用属服务端故障，关闭 4013 而非 4001。"""
        inner, sent = await self._run_middleware_with_exception(
            TokenBackendUnavailable()
        )
        inner.assert_not_called()
        assert sent == [{"type": "websocket.close", "code": 4013}]


class TestMalformedInput:
    """畸形输入 → 不崩溃。"""

    @pytest.mark.asyncio
    async def test_malformed_query_string(self):
        """畸形 query string 不得让中间件崩溃，按无凭据关闭 4001。"""
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
        scope = _make_scope(query_string=b"%%invalid%%", headers=[])
        inner = AsyncMock()
        sent_messages = []

        async def fake_send(msg):
            """发送哨兵：记录发送的消息。"""
            sent_messages.append(msg)

        middleware = JWTAuthMiddleware(inner)
        await middleware(scope, lambda: None, fake_send)

        assert len(sent_messages) == 1
        assert sent_messages[0]["code"] == 4001

    @pytest.mark.asyncio
    async def test_malformed_authorization_header(self):
        """Authorization 头缺少 Bearer 前缀时按无凭据处理。"""
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
        scope = _make_scope(
            query_string=b"",
            headers=[(b"authorization", b"NotBearer something")],
        )
        inner = AsyncMock()
        sent_messages = []

        async def fake_send(msg):
            """发送哨兵：记录发送的消息。"""
            sent_messages.append(msg)

        middleware = JWTAuthMiddleware(inner)
        await middleware(scope, lambda: None, fake_send)

        assert sent_messages[0]["code"] == 4001

    @pytest.mark.asyncio
    async def test_empty_bearer_token(self):
        """Bearer 后为空串时不得当成有效凭据。"""
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
        scope = _make_scope(
            query_string=b"",
            headers=[(b"authorization", b"Bearer ")],
        )
        inner = AsyncMock()
        sent_messages = []

        async def fake_send(msg):
            """发送哨兵：记录发送的消息。"""
            sent_messages.append(msg)

        middleware = JWTAuthMiddleware(inner)
        await middleware(scope, lambda: None, fake_send)

        assert sent_messages[0]["code"] == 4001


class TestDisabledUserRejects:
    """用户被禁用 → websocket.close code=4003。"""

    @pytest.mark.asyncio
    async def test_disabled_user_closes_4003(self):
        """凭据有效但账户被禁用时关闭 4003。"""
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
        payload = _make_payload(is_node=False)
        scope = _make_scope(query_string=b"token=valid", headers=[])
        inner = AsyncMock()
        sent_messages = []

        async def fake_send(msg):
            """发送哨兵：记录发送的消息。"""
            sent_messages.append(msg)

        with patch("src.middleware.JWTWebSocketMiddleware.database_sync_to_async",
                   side_effect=_make_async_db_wrapper(verify_result=payload, disabled_result=True)):
            middleware = JWTAuthMiddleware(inner)
            await middleware(scope, lambda: None, fake_send)

        inner.assert_not_called()
        assert len(sent_messages) == 1
        assert sent_messages[0]["type"] == "websocket.close"
        assert sent_messages[0]["code"] == 4003


class TestNodeConnectionSkipsDisableCheck:
    """节点连接（is_node=True）→ 跳过禁用检查。"""

    @pytest.mark.asyncio
    async def test_node_connection_accepted_without_disable_check(self):
        """节点凭据放行且不触发用户禁用检查，node_uuid 注入 scope。"""
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
        payload = _make_payload(is_node=True, node_uuid="node-uuid-1")
        scope = _make_scope(query_string=b"token=node-token", client=["10.0.0.1", 0])
        scope["headers"] = [(b"user-agent", b"node-agent")]

        inner = AsyncMock()
        disabled_check_calls = []

        def make_wrapper(fn):
            """构造数据库同步替身包装器。"""
            async def async_call(*args, **kwargs):
                """按函数名分派到对应替身结果。"""
                fn_name = getattr(fn, "__name__", "")
                if fn_name == "verify_token":
                    return payload
                if "check_user_disabled" in fn_name:
                    disabled_check_calls.append(True)
                    return False
                return fn(*args, **kwargs)

            return async_call

        async def fake_send(msg):
            """发送哨兵：空实现。"""
            pass

        with patch("src.middleware.JWTWebSocketMiddleware.database_sync_to_async",
                   side_effect=make_wrapper), \
             patch("src.middleware.JWTWebSocketMiddleware.build_principal_from_payload") as build_p:
            build_p.return_value = MagicMock()
            middleware = JWTAuthMiddleware(inner)
            await middleware(scope, lambda: None, fake_send)

        inner.assert_called_once()
        assert scope["is_node"] is True
        assert scope["node_uuid"] == "node-uuid-1"
        assert disabled_check_calls == []


class TestScopeInjection:
    """scope 注入测试。"""

    @pytest.mark.asyncio
    async def test_scope_has_principal_and_context(self):
        """放行后 scope 携带 principal、请求上下文与来源 IP。"""
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
        payload = _make_payload()
        scope = _make_scope(query_string=b"token=valid", client=["192.168.1.1", 0])
        scope["headers"] = [(b"user-agent", b"Mozilla/5.0")]

        inner = AsyncMock()
        principal = MagicMock()

        async def fake_send(msg):
            """发送哨兵：空实现。"""
            pass

        with patch("src.middleware.JWTWebSocketMiddleware.database_sync_to_async",
                   side_effect=_make_async_db_wrapper(verify_result=payload)), \
             patch("src.middleware.JWTWebSocketMiddleware.build_principal_from_payload",
                   return_value=principal):
            middleware = JWTAuthMiddleware(inner)
            await middleware(scope, lambda: None, fake_send)

        assert scope["principal"] is principal
        assert scope["context"] is not None
        assert scope["context"].ip == "192.168.1.1"
