from urllib.parse import parse_qs
import math
import time

from channels.db import database_sync_to_async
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
    for key, value in scope.get('headers') or []:
        if key.lower() == name.lower():
            return value.decode(errors='ignore')
    return ''


def _apply_authenticated_scope(scope: dict, payload: TokenPayload, principal: AuthPrincipal) -> None:
    """将一次已重新验证的身份快照写回 Channels scope。"""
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
    """在每条入站消息前重验连接身份。

    JWT 建连后若只信任初始 scope，禁用用户、撤销登录设备、注销 token、节点
    删除或节点 token 轮换都无法中断既有 WebSocket。这里始终重新走 token
    校验；一次性 ws ticket 则至少校验其短时有效期和当前用户状态。

    返回 ``ok``、``invalid``、``disabled``、``unavailable`` 或 ``anonymous``，
    由 consumer 映射为正确的关闭码。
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
        # 若票据绑定了登录设备 session_id，每次入站消息同样校验设备是否已登出/吊销。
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
        # 认证 middleware 未标记来源的 payload 不应被下游 consumer 当成可信身份。
        return 'invalid'

    if not payload.is_node:
        disabled = await database_sync_to_async(JWTAuthMiddleware._check_user_disabled)(payload.user_id)
        if disabled:
            return 'disabled'

    try:
        principal = await database_sync_to_async(build_principal_from_payload)(payload)
    except Exception as exc:
        # 权限快照无法重建时不能沿用旧权限。
        from src.util.logger import Log

        Log.error(f"WebSocket 身份刷新失败: {type(exc).__name__}")
        return 'unavailable'
    _apply_authenticated_scope(scope, payload, principal)
    return 'ok'


class JWTAuthMiddleware:

    def __init__(self, inner):
        self.inner = inner

    @staticmethod
    def _check_user_disabled(user_id) -> bool:
        """Return True when a non-node user is missing or disabled."""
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
            except TokenBackendUnavailable:
                auth_backend_unavailable = True
        elif ws_ticket:
            ticket_payload = await database_sync_to_async(consume_ws_ticket)(
                ws_ticket,
                expected_path=scope.get("path", ""),
            )
            if ticket_payload:
                issued_at = float(ticket_payload.get("issued_at") or 0.0)
                # 握手阶段先校验票据兑换窗口（60s）：即使缓存后端未按 TTL 淘汰，
                # 过期票据也不能用于建连。连接建立后沿用 access_exp 计寿命。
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
            # 只保存验证通过后的 token；每次 receive 会重新校验其黑名单、登录
            # 设备会话、节点存在性和节点凭据版本。
            scope['_jwt_raw_token'] = token
        refresh_state = await refresh_websocket_authentication(scope)
        if refresh_state == 'unavailable':
            await send({'type': 'websocket.close', 'code': 4013})
            return
        if refresh_state == 'disabled':
            await send({'type': 'websocket.close', 'code': 4003})
            return
        if refresh_state != 'ok':
            await send({'type': 'websocket.close', 'code': 4001})
            return

        return await self.inner(scope, receive, send)

    def _consumer_handles_authentication(self, scope: dict) -> bool:
        """仅允许显式声明 allowAny 的动态插件路由自行校验票据。"""
        from src.apps.plugin.core.dynamic_ws_router import DynamicWSRouter

        if not isinstance(self.inner, DynamicWSRouter):
            return False
        return self.inner.allows_consumer_authentication(str(scope.get('path') or ''))
