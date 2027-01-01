"""WebSocket JWT / ws_ticket 认证中间件：握手认证与每条入站消息的身份重验。"""

from urllib.parse import parse_qs
import math
import time

from src.apps.performance.realtime_io import RealtimeBusy, ws_lookup as database_sync_to_async
from src.apps.auth.service import build_principal_from_payload
from src.apps.core.contracts.context import RequestContext
from src.apps.core.contracts.auth import AuthPrincipal
from src.util.jwtUtils import (
    JWT_ACCESS_EXPIRE,
    TokenBackendUnavailable,
    TokenBlacklisted,
    TokenExpired,
    TokenInvalid,
    TokenPayload,
    TokenTypeMismatch,
    verify_token,
)
from src.util.ticketUtils import WS_TICKET_TTL, consume_ws_ticket


def _get_header(scope: dict, name: bytes) -> str:
    """在 ASGI 连接 scope 中不区分大小写地查找请求头值。

    Args:
        scope: ASGI 连接 scope 字典。
        name: 请求头名称字节串。

    Returns:
        解码后的请求头字符串；不存在时返回空字符串。
    """
    for key, value in scope.get('headers') or []:
        if key.lower() == name.lower():
            return value.decode(errors='ignore')
    return ''


def _apply_authenticated_scope(scope: dict, payload: TokenPayload, principal: AuthPrincipal) -> None:
    """将一次已重新验证的身份快照写回 Channels scope。

    Args:
        scope: 待更新的 ASGI WebSocket 连接 scope。
        payload: 已验证的 ``TokenPayload`` 实例。
        principal: 重建后的 ``AuthPrincipal`` 权限主体快照。
    """
    scope['jwt_payload'] = payload
    scope['user_id'] = payload.user_id
    scope['username'] = payload.username
    scope['is_node'] = payload.is_node
    scope['node_uuid'] = payload.node_uuid
    scope['principal'] = principal
    scope['context'] = RequestContext(
        request_id=f"ws:{payload.jti}",
        principal=principal,
        ip=(scope.get("client") or ["", ""])[0] or "",
        user_agent=dict(scope.get("headers") or []).get(b"user-agent", b"").decode(errors="ignore"),
        locale="zh-hans",
        trace_id=f"ws:{payload.jti}",
    )


async def refresh_websocket_authentication(scope: dict) -> str:
    """刷新连接身份；认证后端繁忙（RealtimeBusy）时返回 unavailable。"""
    try:
        return await _refresh_identity(scope)
    except RealtimeBusy:
        return 'unavailable'


async def _refresh_identity(scope: dict) -> str:
    """在每条入站消息前重验 WebSocket 连接身份。

    建连后若只信任初始 scope，禁用用户、撤销登录设备、注销令牌、节点删除或
    节点令牌轮换均无法中断既有连接。访问令牌始终重新校验；一次性 ``ws_ticket``
    则至少校验短时有效期、会话吊销状态与当前用户状态。

    Args:
        scope: 包含认证元数据的 ASGI WebSocket 连接 scope。

    Returns:
        返回 ``"ok"``、``"invalid"``、``"disabled"``、``"unavailable"`` 或 ``"anonymous"``，
        由 consumer 映射为对应的 WebSocket 关闭码。
    """
    original_payload = scope.get('jwt_payload')
    if original_payload is None:
        return 'anonymous'
    if not isinstance(original_payload, TokenPayload):
        return 'invalid'

    raw_token = scope.get('_jwt_raw_token')
    if raw_token:
        try:
            payload = await database_sync_to_async(verify_token)(raw_token, token_type='access')
        except (TokenExpired, TokenBlacklisted, TokenInvalid, TokenTypeMismatch):
            return 'invalid'
        except TokenBackendUnavailable:
            return 'unavailable'
    elif original_payload.token_type == 'ws_ticket':
        if original_payload.exp <= time.time():
            return 'invalid'
        payload = original_payload
        # 若票据绑定了登录设备 session_id，每次入站消息同样校验设备是否已登出或吊销。
        if payload.session_id and not payload.is_node:
            try:
                from src.apps.auth.models import UserLoginDevice

                session_active = await database_sync_to_async(
                    lambda: UserLoginDevice.objects.filter(
                        session_id=payload.session_id,
                        user_id=payload.user_id,
                        revoked_at__isnull=True,
                    ).exists()
                )()
            except Exception:
                return 'unavailable'
            if not session_active:
                return 'invalid'
    else:
        # 认证中间件未标记来源的载荷不得被下游 consumer 当作可信身份。
        return 'invalid'

    if not payload.is_node:
        disabled = await database_sync_to_async(JWTAuthMiddleware._check_user_disabled)(payload.user_id)
        if disabled:
            return 'disabled'

    try:
        principal = await database_sync_to_async(build_principal_from_payload)(payload)
    except Exception as exc:
        # 权限快照无法重建时不得沿用旧权限。
        from src.util.logger import Log

        Log.error(f"WebSocket 身份刷新失败: {type(exc).__name__}")
        return 'unavailable'
    _apply_authenticated_scope(scope, payload, principal)
    return 'ok'


class JWTAuthMiddleware:
    """通过 JWT 或 ``ws_ticket`` 认证 WebSocket 握手的 Channels ASGI 中间件。"""

    def __init__(self, inner):
        """使用下游 ASGI 应用初始化中间件。

        Args:
            inner: 下游 ASGI 可调用对象或路由器。
        """
        self.inner = inner

    @staticmethod
    def _check_user_disabled(user_id) -> bool:
        """检查非节点用户是否不存在或已被禁用。

        Args:
            user_id: 用户账户主键，或 ``None``。

        Returns:
            用户不存在、已禁用或检查失败时返回 True，否则返回 False。
        """
        if user_id is None:
            return False
        try:
            from src.apps.user_manager.models import User

            user = User.objects.filter(id=user_id).only("disable").first()
            if user is None:
                return True
            return bool(user.disable)
        except Exception:
            # 认证存储不可用时不得继续使用陈旧连接身份。
            return True

    async def __call__(self, scope, receive, send):
        """认证 WebSocket 握手请求并委托给下游 ASGI 应用。

        Args:
            scope: ASGI WebSocket 连接 scope。
            receive: ASGI receive 可调用对象。
            send: ASGI send 可调用对象。

        Returns:
            下游 ASGI 应用的 awaited 结果；提前关闭连接时返回 ``None``。
        """
        query_string = scope.get('query_string', b'').decode()
        query_params = parse_qs(query_string)
        token = query_params.get('token', [None])[0]
        ws_ticket = query_params.get('ws_ticket', [None])[0]
        auth_header = _get_header(scope, b'authorization')
        if auth_header.startswith('Bearer '):
            token = auth_header.split(' ', 1)[1].strip()

        payload = None
        ticket_payload = None
        auth_backend_unavailable = False
        if token:
            try:
                payload = await database_sync_to_async(verify_token)(token, token_type='access')
            except (TokenExpired, TokenBlacklisted, TokenInvalid, TokenTypeMismatch):
                payload = None
            except (TokenBackendUnavailable, RealtimeBusy):
                auth_backend_unavailable = True
        elif ws_ticket:
            try:
                ticket_payload = await database_sync_to_async(consume_ws_ticket)(
                    ws_ticket,
                    expected_path=scope.get("path", ""),
                )
            except RealtimeBusy:
                await send({'type': 'websocket.close', 'code': 4013})
                return
            if ticket_payload:
                issued_at = float(ticket_payload.get("issued_at") or 0.0)
                # 握手阶段先校验 60s 票据兑换窗口：即使缓存后端尚未按 TTL 淘汰，
                # 过期票据也不能用于建连。
                if not math.isfinite(issued_at) or time.time() - issued_at > WS_TICKET_TTL:
                    await send({'type': 'websocket.close', 'code': 4001})
                    return
                # ws_ticket 的 60s TTL 仅用于握手兑换；建连后会话有效期沿用签发时的
                # access_exp（未提供时回退为 JWT_ACCESS_EXPIRE），避免 60 秒后误踢活跃连接。
                raw_access_exp = ticket_payload.get("access_exp")
                try:
                    connection_exp = float(raw_access_exp) if raw_access_exp else (issued_at + JWT_ACCESS_EXPIRE)
                except (TypeError, ValueError):
                    connection_exp = issued_at + JWT_ACCESS_EXPIRE
                if not math.isfinite(connection_exp) or connection_exp <= time.time():
                    await send({'type': 'websocket.close', 'code': 4001})
                    return
                auth_session_id = ticket_payload.get("auth_session_id") or None
                payload = TokenPayload(
                    jti=f"ws-ticket:{ws_ticket}",
                    user_id=int(ticket_payload.get("user_id") or 0),
                    username=str(ticket_payload.get("username") or ""),
                    token_type="ws_ticket",
                    is_node=bool(ticket_payload.get("is_node", False)),
                    node_uuid=ticket_payload.get("node_uuid"),
                    iat=issued_at,
                    exp=connection_exp,
                    session_id=auth_session_id,
                )

        if auth_backend_unavailable:
            await send({'type': 'websocket.close', 'code': 4013})
            return

        if not payload and self._consumer_handles_authentication(scope):
            scope['jwt_payload'] = None
            scope['user_id'] = 0
            scope['username'] = ''
            scope['is_node'] = False
            scope['node_uuid'] = None
            principal = AuthPrincipal.anonymous()
            scope['principal'] = principal
            scope['context'] = RequestContext(
                request_id='ws:consumer-ticket',
                principal=principal,
                ip=(scope.get('client') or ['', ''])[0] or '',
                user_agent=dict(scope.get('headers') or []).get(b'user-agent', b'').decode(errors='ignore'),
                locale='zh-hans',
                trace_id='ws:consumer-ticket',
            )
            return await self.inner(scope, receive, send)

        if not payload:
            import time as _time
            import base64
            import json as _json
            from src.util.logger import Log
            _has_token = bool(token)
            _token_exp = None
            if token:
                try:
                    parts = token.split('.')
                    if len(parts) >= 2:
                        payload_part = parts[1] + '=' * (4 - len(parts[1]) % 4)
                        decoded = _json.loads(base64.urlsafe_b64decode(payload_part))
                        _token_exp = decoded.get('exp')
                except Exception:
                    pass
            _now = _time.time()
            _exp_diff = (_token_exp - _now) if _token_exp else None
            Log.info(f"[JWTAuthMiddleware] WS 认证失败 path={scope.get('path')} has_token={_has_token} has_header={bool(auth_header)} exp={_token_exp} now={_now:.1f} exp_diff={_exp_diff}")
            await send({'type': 'websocket.close', 'code': 4001})
            return
        if ticket_payload is not None:
            scope['ws_ticket_payload'] = ticket_payload
        scope['jwt_payload'] = payload
        if token:
            # 仅保存校验通过的令牌；每次 receive 会重新校验其黑名单、登录设备会话、
            # 节点存在性与节点凭据版本。
            scope['_jwt_raw_token'] = token
        refresh_state = await refresh_websocket_authentication(scope)
        ws_path = str(scope.get('path') or '')
        ws_req_id = _get_header(scope, b'x-request-id')[:64]
        try:
            from src.apps.performance.diagnostics import get_diagnostics_engine

            _diag = get_diagnostics_engine()
        except Exception:
            _diag = None
        if refresh_state == 'unavailable':
            if _diag is not None:
                _diag.record_stream_event(kind="ws", phase="rejected", path=ws_path, request_id=ws_req_id, detail="auth_unavailable")
            await send({'type': 'websocket.close', 'code': 4013})
            return
        if refresh_state == 'disabled':
            if _diag is not None:
                _diag.record_stream_event(kind="ws", phase="rejected", path=ws_path, request_id=ws_req_id, detail="account_disabled")
            await send({'type': 'websocket.close', 'code': 4003})
            return
        if refresh_state != 'ok':
            if _diag is not None:
                _diag.record_stream_event(kind="ws", phase="rejected", path=ws_path, request_id=ws_req_id, detail="unauthorized")
            await send({'type': 'websocket.close', 'code': 4001})
            return

        ws_started = time.monotonic()
        if _diag is not None:
            _diag.record_stream_event(kind="ws", phase="connect", path=ws_path, request_id=ws_req_id)
        try:
            return await self.inner(scope, receive, send)
        finally:
            if _diag is not None:
                _diag.record_stream_event(
                    kind="ws",
                    phase="disconnect",
                    path=ws_path,
                    request_id=ws_req_id,
                    duration_ms=(time.monotonic() - ws_started) * 1000.0,
                )

    def _consumer_handles_authentication(self, scope: dict) -> bool:
        """仅允许显式声明 ``allowAny`` 的动态插件路由自行校验票据。

        Args:
            scope: ASGI WebSocket 连接 scope。

        Returns:
            下游 ``DynamicWSRouter`` 将认证委托给 consumer 时返回 True。
        """
        from src.apps.plugin.core.dynamic_ws_router import DynamicWSRouter

        if not isinstance(self.inner, DynamicWSRouter):
            return False
        return self.inner.allows_consumer_authentication(str(scope.get('path') or ''))
