import re
from collections.abc import Mapping
import uuid
from django.apps import apps
from django.core.cache import cache
from django.db import transaction
from django.utils import timezone
from rest_framework.decorators import action
from rest_framework.authentication import BaseAuthentication
from rest_framework.permissions import AllowAny
from rest_framework.viewsets import GenericViewSet

from src.util.cache_keys import CACHE_KEY_USER_TEMP_LIMIT
from src.util.response_serializers import api_success, api_fail, api_error, i18n_text
from src.util.messages import MSG_ACCOUNT_DISABLED, MSG_ALREADY_LOGGED_IN, MSG_LOGIN_SUCCESS, MSG_LOGOUT_SUCCESS, MSG_NOT_LOGGED_IN, MSG_OTP_CODE_INCORRECT, MSG_OTP_REQUIRED, MSG_PASSWORD_DECRYPT_FAILED, MSG_PERMISSION_DENIED, MSG_REFRESH_SUCCESS, MSG_REFRESH_TOKEN_EXPIRED, MSG_REFRESH_TOKEN_INVALID, MSG_REFRESH_TOKEN_MISSING, MSG_REFRESH_TOKEN_REVOKED, MSG_SUCCESS, MSG_TEMPORARILY_LIMITED, MSG_TOKEN_TYPE_MISMATCH, MSG_USERNAME_OR_PASSWORD_WRONG, MSG_USERNAME_PASSWORD_REQUIRED
from src.util.Request import getClientIp
from src.util.logger import Log
from src.util.jwtUtils import (
    generate_access_token, generate_refresh_token,
    blacklist_token, JWT_ACCESS_EXPIRE, verify_token, refresh_tokens,
    TokenExpired, TokenInvalid, TokenBlacklisted, TokenTypeMismatch,
    TokenBackendUnavailable, TokenUserDisabled,
)
from src.apps.core.crypto.password_kem import get_active_public_key_bundle
from src.util.password_transport import PasswordTransportError, read_transport_password
from src.util.ticketUtils import DOWNLOAD_TICKET_TTL, WS_TICKET_TTL, issue_download_ticket, issue_ws_ticket
from src.util.download_ticket_paths import is_download_ticket_path_allowed
from src.apps.auth.serializers import LoginSerializer, RefreshTokenSerializer
from src.apps.auth.services.two_factor import (
    get_two_factor_state,
    login_two_factor_required,
    user_has_two_factor,
    verify_two_factor,
)
from src.apps.auth.services.login_devices import create_login_device, revoke_payload_device
from src.apps.auth.services.session_revocation_events import record_user_sessions_revoked
from src.apps.auth.models import UserSessionRevocationEvent
from src.apps.core.audit.publisher import default_audit_publisher
from src.apps.user_manager.util.userUtils import get_user_by_username, verify_username_and_password
from src.apps.auth.service import get_permissions, get_primary_role, get_user_role_ids
from src.apps.core.captcha.auth_hooks import (
    clear_login_failure,
    enforce_login_captcha,
    get_login_captcha_challenge,
    get_login_failure_count,
    record_login_failure,
    record_login_ip_failure,
)


class _NoAuth(BaseAuthentication):
    """为公开端点禁用默认认证的 DRF 认证占位类。"""

    def authenticate(self, request):
        """跳过认证且不返回已认证用户。

        Args:
            request: 传入的 DRF 请求对象。

        Returns:
            始终返回 ``None``。
        """
        return None


WS_TICKET_ALLOWED_EXACT_PATHS = {
    "/api/container-images/streams/tasks/sse",
    "/api/dashboard/stream",
    "/api/messages/stream/sse",
    "/api/nodes/installs/streams/tasks/sse",
    "/api/screen/stream",
}


def is_allowed_ws_ticket_path(path: str) -> bool:
    """校验目标路径是否允许绑定到 WebSocket/SSE 票据。

    Args:
        path: 签发票据时提交的可选请求路径。

    Returns:
        路径为空或匹配允许的实时通道模式时返回 ``True``，否则返回 ``False``。
    """
    if not path:
        return True
    if not path.startswith("/") or "\x00" in path or ".." in path:
        return False
    if path.startswith("/api/plugins/"):
        return True
    if path.startswith("/ws/"):
        return True
    if re.fullmatch(r"/api/nodes/system-logs/follows/[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}/sse", path):
        return True
    if re.fullmatch(r"/api/nodes/system-maintenance/operations/[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}/stream", path):
        return True
    if re.fullmatch(r"/api/cluster-maintenance-runs/[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}/stream/sse", path):
        return True
    return path in WS_TICKET_ALLOWED_EXACT_PATHS


# 部分实时通道还需要额外权限，取票时按 path 取这里的能力码做校验。
# 未列入的 path 仍走默认放行逻辑。
_WS_TICKET_PATH_PERMISSIONS = {
    "/api/screen/stream": "screen.read",
    # 安装任务流是全局频道，推送全部节点的安装目标与日志：与任务接口同权限。
    "/api/nodes/installs/streams/tasks/sse": "node.edit",
}


def get_config():
    """惰性获取当前生效的系统配置对象。

    Returns:
        来自 ``setting`` 应用的配置对象。
    """
    return apps.get_app_config('setting').get_config()


def _publish_user_event(event_name: str, payload: dict) -> None:
    """向插件总线广播用户生命周期事件（非阻断）。

    ``user.login`` 与 ``user.logout`` 走此入口：事件名在冻结契约内校验，
    载荷不含凭据或令牌，发布失败仅记日志不影响登录与登出主流程。

    Args:
        event_name: 待广播的冻结事件名称。
        payload: 不含敏感信息的事件载荷字典。
    """
    try:
        from src.apps.core.events.host_publish import host_publish_plugin_event

        host_publish_plugin_event(event_name, payload)
    except Exception as exc:
        Log.warning(f"{event_name} 插件事件发布失败: {exc}")


class AuthViewSet(GenericViewSet):
    """实现用户登录、登出、令牌刷新、票据签发与状态查询的 ViewSet。"""

    permission_classes = [AllowAny]
    authentication_classes = [_NoAuth]
    serializer_class = LoginSerializer

    @action(detail=False, methods=['get'])
    def public_key(self, request):
        """返回用于密码加密传输的活跃 ML-KEM-1024 公钥包。

        Args:
            request: 传入的 DRF 请求对象。

        Returns:
            包含活跃公钥包的成功响应。
        """
        return api_success(
            data=get_active_public_key_bundle(),
            message=i18n_text(MSG_SUCCESS, fallback="success"),
        )

    @action(detail=False, methods=['post'])
    def login(self, request):
        """校验密码、验证码与可选 2FA 并签发 JWT 令牌对。

        Args:
            request: 携带已校验登录字段的 DRF 请求对象。

        Returns:
            成功时返回令牌对与用户信息；凭据错误、限流、验证码、禁用或 2FA 失败时返回错误响应。
        """
        req_data = request.validated_data
        username = req_data.get("username", "")
        password = ""
        otp_code = req_data.get("otp_code", "")
        two_factor_code = req_data.get("two_factor_code", "") or otp_code
        two_factor_method = req_data.get("two_factor_method", "")
        two_factor_payload = req_data.get("two_factor") or {}
        if isinstance(two_factor_payload, dict):
            two_factor_code = two_factor_payload.get("code") or two_factor_code
            two_factor_method = two_factor_payload.get("method") or two_factor_method
        device_name = req_data.get("device_name", "")

        try:
            password = read_transport_password(
                request,
                req_data,
                plaintext_field="password",
                encrypted_field="encrypted_password",
            )
        except PasswordTransportError as exc:
            Log.warning(f"登录密码传输被拒绝: {exc}")
            return api_error(
                message=i18n_text(MSG_PASSWORD_DECRYPT_FAILED, fallback="密码解密失败"),
                code="DECRYPT_FAILED",
                http_status=400,
            )

        if not username or not password:
            return api_error(
                message=i18n_text(MSG_USERNAME_PASSWORD_REQUIRED, fallback="用户名或密码不能为空"),
                code="MISSING_FIELDS",
                http_status=400,
            )

        ip = getClientIp(request)

        limit = cache.get(f"{CACHE_KEY_USER_TEMP_LIMIT}_{ip}")
        config = get_config()
        login_error_count = config.security.login_error_count
        if limit is not None and login_error_count is not None and limit >= login_error_count:
            return api_error(
                message=i18n_text(MSG_TEMPORARILY_LIMITED, fallback="您已被临时限制登录，请稍后再试"),
                code="RATE_LIMITED",
                http_status=429,
            )

        captcha_response = enforce_login_captcha(
            request,
            username,
            get_login_failure_count(ip, username),
        )
        if captcha_response:
            return captcha_response

        user_obj = get_user_by_username(username)
        if user_obj is None or not verify_username_and_password(user_obj, password):
            expiry = config.security.login_expiry if config.security.login_expiry else 1
            # IP 维度与用户维度计数均原子自增，避免并发冲击穿登录/2FA 限速。
            record_login_ip_failure(ip, expiry * 60)
            failed_count = record_login_failure(ip, username, expiry * 60)
            captcha_payload = get_login_captcha_challenge(request, username, failed_count) or {}
            return api_fail(
                message=i18n_text(MSG_USERNAME_OR_PASSWORD_WRONG, fallback="用户名或密码错误"),
                code="INVALID_CREDENTIALS",
                http_status=401,
                **captcha_payload,
            )

        if user_obj.disable:
            return api_fail(
                message=i18n_text(MSG_ACCOUNT_DISABLED, fallback="账户被禁用，请联系管理员"),
                code="ACCOUNT_DISABLED",
                http_status=403,
            )

        if login_two_factor_required(user_obj) and not two_factor_code:
            two_factor_state = get_two_factor_state(user_obj, request=request, purpose="login")
            return api_fail(
                message=i18n_text(MSG_OTP_REQUIRED, fallback="需要OTP验证码"),
                code="OTP_REQUIRED",
                http_status=400,
                requireOTP=True,
                require2FA=True,
                twoFactor=two_factor_state,
            )

        if login_two_factor_required(user_obj) and two_factor_code:
            if not verify_two_factor(
                user_obj,
                two_factor_code,
                request=request,
                purpose="login",
                method=two_factor_method,
            ):
                # 2FA 验证失败同样计入登录失败限速，防止 6 位验证码被无限制并发爆破。
                expiry = config.security.login_expiry if config.security.login_expiry else 1
                record_login_ip_failure(ip, expiry * 60)
                record_login_failure(ip, username, expiry * 60)
                return api_fail(
                    message=i18n_text(MSG_OTP_CODE_INCORRECT, fallback="OTP验证码错误"),
                    code="INVALID_OTP",
                    http_status=401,
                    requireOTP=True,
                    require2FA=True,
                )

        clear_login_failure(ip, username)

        session_id = str(uuid.uuid4())
        access_jti = str(uuid.uuid4())
        refresh_jti = str(uuid.uuid4())
        access_token = generate_access_token(user_obj.id, user_obj.userName, session_id=session_id, jti=access_jti)
        refresh_token = generate_refresh_token(user_obj.id, user_obj.userName, session_id=session_id, jti=refresh_jti)
        try:
            create_login_device(
                user=user_obj,
                request=request,
                session_id=session_id,
                access_jti=access_jti,
                refresh_jti=refresh_jti,
                device_name=device_name,
            )
        except TokenUserDisabled:
            return api_fail(
                message=i18n_text(MSG_ACCOUNT_DISABLED, fallback="账户被禁用，请联系管理员"),
                code="ACCOUNT_DISABLED",
                http_status=403,
            )
        primary_role = get_primary_role(user_obj.id)
        role_ids = list(get_user_role_ids(user_obj.id))

        Log.success(f"用户[{user_obj.userName}]已登陆 (JWT)")
        user_obj.lastLoginIP = getClientIp(request)
        user_obj.lastLoginTime = timezone.now()
        user_obj.save(update_fields=["lastLoginIP", "lastLoginTime"])
        default_audit_publisher.write_audit(user_obj.id, "用户登录", "用户认证", user_obj.lastLoginIP)
        default_audit_publisher.write_user_session_log(user_id=user_obj.id, action=0, ip=user_obj.lastLoginIP)

        # 用户登录事件：落库后广播（非阻断，载荷仅 id/用户名/IP，不含凭据）。
        _user_id = user_obj.id
        _user_name = user_obj.userName
        _ip = user_obj.lastLoginIP
        transaction.on_commit(
            lambda: _publish_user_event("user.login", {"user_id": _user_id, "userName": _user_name, "ip": _ip})
        )

        return api_success(
            data={
                "access": access_token,
                "refresh": refresh_token,
                "user": {
                    'id': user_obj.id,
                    "userName": user_obj.userName,
                    "realName": user_obj.realName,
                    "email": user_obj.email,
                    "enableOTP": user_has_two_factor(user_obj),
                    "enable2FA": user_has_two_factor(user_obj),
                    "twoFactorMethods": get_two_factor_state(user_obj).get("methods", []),
                    "group": primary_role.name if primary_role else None,
                    "roleId": primary_role.id if primary_role else None,
                    "roleIds": role_ids,
                    "roleName": primary_role.name if primary_role else None,
                    "permissionId": primary_role.id if primary_role else None,
                    "permissionName": primary_role.name if primary_role else None,
                    "permissions": list(get_permissions(user_obj.id)),
                    "isNewUser": user_obj.isNewUser,
                },
            },
            message=i18n_text(MSG_LOGIN_SUCCESS, fallback="登录成功"),
        )

    @action(detail=False, methods=['post'])
    def logout(self, request):
        """在退出登录时撤销当前会话或拉黑旧版访问令牌。

        Args:
            request: 携带可选 Bearer 访问令牌的 DRF 请求对象。

        Returns:
            成功响应；撤销状态后端不可用时返回 503。
        """
        auth_header = request.META.get('HTTP_AUTHORIZATION', '')
        if auth_header.startswith('Bearer '):
            token = auth_header.split(' ', 1)[1].strip()
            try:
                payload = verify_token(token, token_type='access')
                with transaction.atomic():
                    revoke_payload_device(payload)
                    if not payload.is_node:
                        record_user_sessions_revoked(
                            user_id=payload.user_id,
                            reason=UserSessionRevocationEvent.REASON_LOGOUT,
                            idempotency_key=f"logout-access-token:{payload.jti}",
                        )
                    default_audit_publisher.write_audit(payload.user_id, "退出登录", "用户认证", getClientIp(request))
                    default_audit_publisher.write_user_session_log(user_id=payload.user_id, action=1, ip=getClientIp(request))
                    # 用户登出事件：事务提交后广播（节点 token 登出不发用户事件）。
                    if not payload.is_node:
                        _logout_user_id = payload.user_id
                        _logout_reason = "logout"
                        transaction.on_commit(
                            lambda: _publish_user_event(
                                "user.logout",
                                {"user_id": _logout_user_id, "reason": _logout_reason},
                            )
                        )
                if not payload.session_id:
                    blacklist_token(payload.jti, JWT_ACCESS_EXPIRE)
            except (TokenExpired, TokenInvalid, TokenBlacklisted, TokenTypeMismatch):
                pass
            except TokenBackendUnavailable:
                return api_fail(
                    message="认证状态服务暂不可用",
                    code="AUTH_BACKEND_UNAVAILABLE",
                    http_status=503,
                )
        return api_success(message=i18n_text(MSG_LOGOUT_SUCCESS, fallback="登出成功"))

    @action(detail=False, methods=['post'])
    def refresh(self, request):
        """使用有效刷新令牌轮换签发新的访问令牌与刷新令牌。

        Args:
            request: 携带已校验刷新令牌的 DRF 请求对象。

        Returns:
            成功时返回新令牌对，失败时返回说明拒绝原因的错误响应。
        """
        serializer = RefreshTokenSerializer(data=request.validated_data)
        if not serializer.is_valid():
            return api_error(
                message=i18n_text(MSG_REFRESH_TOKEN_MISSING, fallback="刷新令牌不能为空"),
                code="MISSING_REFRESH_TOKEN",
                http_status=400,
            )

        try:
            access, refresh = refresh_tokens(serializer.validated_data['refresh'])
        except TokenExpired:
            return api_fail(
                message=i18n_text(MSG_REFRESH_TOKEN_EXPIRED, fallback="刷新令牌已过期，请重新登录"),
                code="REFRESH_TOKEN_EXPIRED",
                http_status=401,
            )
        except TokenBlacklisted:
            return api_fail(
                message=i18n_text(MSG_REFRESH_TOKEN_REVOKED, fallback="刷新令牌已被撤销"),
                code="REFRESH_TOKEN_REVOKED",
                http_status=401,
            )
        except TokenTypeMismatch:
            return api_fail(
                message=i18n_text(MSG_TOKEN_TYPE_MISMATCH, fallback="令牌类型错误"),
                code="TOKEN_TYPE_MISMATCH",
                http_status=401,
            )
        except TokenUserDisabled:
            return api_fail(
                message=i18n_text(MSG_ACCOUNT_DISABLED, fallback="账户被禁用，请联系管理员"),
                code="ACCOUNT_DISABLED",
                http_status=403,
            )
        except TokenInvalid:
            return api_fail(
                message=i18n_text(MSG_REFRESH_TOKEN_INVALID, fallback="刷新令牌无效"),
                code="REFRESH_TOKEN_INVALID",
                http_status=401,
            )
        except TokenBackendUnavailable:
            return api_fail(
                message="认证状态服务暂不可用",
                code="AUTH_BACKEND_UNAVAILABLE",
                http_status=503,
            )

        return api_success(
            data={"access": access, "refresh": refresh},
            message=i18n_text(MSG_REFRESH_SUCCESS, fallback="刷新成功"),
        )

    @action(detail=False, methods=['post'])
    def ws_ticket(self, request):
        """签发用于 WebSocket 或 SSE 通道的短期一次性票据。

        Args:
            request: 已认证的 DRF 请求对象，支持可选的 ``purpose``、``path``、``session_id``。

        Returns:
            包含票据与有效期的响应；未认证、非法或越权请求返回错误响应。
        """
        payload = request.jwt_payload
        if not payload or payload.is_node or payload.token_type != "access":
            return api_fail(
                message=i18n_text(MSG_NOT_LOGGED_IN, fallback="未登录"),
                code="NOT_AUTHENTICATED",
                http_status=401,
            )
        
        # 支持 purpose/path/session_id 绑定；拒绝未知字段，避免票据契约悄然扩张。
        ticket_request = request.data
        allowed_fields = {"purpose", "path", "session_id"}
        if not isinstance(ticket_request, Mapping) or set(ticket_request) - allowed_fields:
            return api_fail(message="WebSocket票据请求包含未知字段", code="INVALID_WS_TICKET_REQUEST", http_status=400)
        purpose = ticket_request.get("purpose", "general")
        path = ticket_request.get("path", "")
        session_id = ticket_request.get("session_id", "")
        if (
            not isinstance(purpose, str)
            or not isinstance(path, str)
            or not isinstance(session_id, str)
            or len(purpose) > 64
            or len(path) > 512
            or len(session_id) > 128
        ):
            return api_fail(message="WebSocket票据请求字段非法", code="INVALID_WS_TICKET_REQUEST", http_status=400)
        
        # 校验 path 格式并限制到已知实时通道，防止跨路径票据滥用。
        if not is_allowed_ws_ticket_path(path):
            return api_fail(
                message="无效的WebSocket路径",
                code="INVALID_PATH",
                http_status=400,
            )

        # 按 _WS_TICKET_PATH_PERMISSIONS 中的配置校验路径附加权限。
        path_permission = _WS_TICKET_PATH_PERMISSIONS.get(path)
        if path_permission:
            from src.apps.auth.service import build_principal_from_payload, check_permission
            principal = build_principal_from_payload(payload)
            if not check_permission(principal, path_permission):
                return api_fail(
                    message=i18n_text(MSG_PERMISSION_DENIED, fallback="权限不足"),
                    code="PERMISSION_DENIED",
                    http_status=403,
                )

        ticket = issue_ws_ticket(
            payload={
                "user_id": payload.user_id,
                "username": payload.username,
                "is_node": False,
                "auth_session_id": payload.session_id,
                "access_exp": payload.exp,
            },
            purpose=purpose,
            path=path,
            session_id=session_id,
        )
        return api_success(
            data={
                "ticket": ticket,
                "expires": WS_TICKET_TTL,
            },
            message=i18n_text(MSG_SUCCESS, fallback="success"),
        )

    @action(detail=False, methods=['post'])
    def download_ticket(self, request):
        """签发可选绑定路径的短期一次性下载票据。

        Args:
            request: 已认证的 DRF 请求对象，支持可选的 ``path`` 字段。

        Returns:
            包含下载票据与有效期的响应，非法或未认证请求返回错误响应。
        """
        payload = request.jwt_payload
        if not payload or payload.is_node or payload.token_type != "access":
            return api_fail(
                message=i18n_text(MSG_NOT_LOGGED_IN, fallback="未登录"),
                code="NOT_AUTHENTICATED",
                http_status=401,
            )
        # 可选路径绑定：调用方给出目标资源路径时，票据只能在该路径上使用。
        ticket_request = request.data
        allowed_fields = {"path"}
        if not isinstance(ticket_request, Mapping) or set(ticket_request) - allowed_fields:
            return api_fail(message="下载票据请求包含未知字段", code="INVALID_DOWNLOAD_TICKET_REQUEST", http_status=400)
        bound_path = str(ticket_request.get("path") or "").strip()
        if len(bound_path) > 512:
            return api_fail(message="下载票据路径过长", code="INVALID_DOWNLOAD_TICKET_REQUEST", http_status=400)
        if bound_path and not is_download_ticket_path_allowed(bound_path):
            return api_fail(message="该路径不允许使用下载票据", code="INVALID_DOWNLOAD_TICKET_PATH", http_status=400)
        ticket = issue_download_ticket({
            "user_id": payload.user_id,
            "username": payload.username,
            "is_node": False,
            "path": bound_path,
        })
        return api_success(
            data={
                "ticket": ticket,
                "expires": DOWNLOAD_TICKET_TTL,
            },
            message=i18n_text(MSG_SUCCESS, fallback="success"),
        )

    @action(detail=False, methods=['get'])
    def status(self, request):
        """检查当前请求上的 Bearer 访问令牌是否有效。

        Args:
            request: 携带可选 Authorization 头的 DRF 请求对象。

        Returns:
            已认证时返回状态与 ``user_id``；未认证返回 401；后端故障返回 503。
        """
        auth_header = request.META.get('HTTP_AUTHORIZATION', '')
        token = ''
        if auth_header.startswith('Bearer '):
            token = auth_header.split(' ', 1)[1].strip()
        if token:
            try:
                payload = verify_token(token, token_type='access')
                return api_success(
                    data={"authenticated": True, "user_id": payload.user_id},
                    message=i18n_text(MSG_ALREADY_LOGGED_IN, fallback="已登录"),
                )
            except (TokenExpired, TokenBlacklisted, TokenInvalid, TokenTypeMismatch):
                pass
            except TokenBackendUnavailable:
                return api_fail(
                    message="认证状态服务暂不可用",
                    code="AUTH_BACKEND_UNAVAILABLE",
                    http_status=503,
                )
        return api_fail(
            message=i18n_text(MSG_NOT_LOGGED_IN, fallback="未登录"),
            code="NOT_AUTHENTICATED",
            http_status=401,
        )
