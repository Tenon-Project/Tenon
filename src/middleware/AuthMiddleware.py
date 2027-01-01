import re
from dataclasses import dataclass
from hashlib import sha256
from src.apps.core.contracts.auth import AuthPrincipal
from django.utils.deprecation import MiddlewareMixin
from src.util.response_serializers import api_fail, i18n_text
from src.util.messages import MSG_ACCOUNT_DISABLED, MSG_ILLEGAL_ACCESS, MSG_NOT_LOGGED_IN, MSG_TOKEN_EXPIRED, MSG_TOKEN_INVALID, MSG_TOKEN_MISSING, MSG_TOKEN_REVOKED
from src.util.jwtUtils import TokenBackendUnavailable, TokenPayload, verify_token, SimpleUser, TokenExpired, TokenBlacklisted, TokenInvalid, TokenTypeMismatch
from src.util.ticketUtils import consume_download_ticket, verify_guarded_stream_download_ticket
from src.util.download_ticket_paths import is_download_ticket_path_allowed, is_registered_download_stream_path


@dataclass(frozen=True, slots=True, repr=False)
class VerifiedBearer:
    request_id: int
    digest: bytes
    payload: TokenPayload
    principal: AuthPrincipal

    def matches(self, request, token):
        return self.request_id == id(request) and self.digest == sha256(token.encode()).digest()


class AuthMiddleware(MiddlewareMixin):
    """执行 JWT、票据与路由级认证的 Django 中间件。"""

    INTERNAL_HMAC_PATHS = {
        "/_internal/runtime/events",
        "/_internal/runtime/hosts/heartbeat",
        "/api/auth/node/renew-cert",
        "/api/auth/node/method-policies",
        "/internal/sftp/auth/",
        "/api/plugins/gateway/internal/snapshot",
        "/api/plugins/gateway/internal/changes",
        "/api/plugins/gateway/internal/ack",
        "/api/plugins/gateway/internal/endpoints/report",
    }
    NODE_ALLOWED_PATHS = {
        "/api/files/node/download",
        "/api/files/node/download/",
    }

    PUBLIC_PATHS = {
        "/login",
        "/healthz",
        "/healthz/",
        "/api/schema",
        "/api/schema/",
        "/api/docs",
        "/api/docs/",
        "/api/auth/login",
        "/api/auth/logout",
        "/api/auth/public-key",
        "/api/auth/node-login",
        "/api/auth/node-login/",
        "/api/auth/nodeAuth",
        "/api/auth/nodeAuth/",
        "/api/auth/node/ca",
        "/api/auth/node/enroll",
        "/api/settings/server-config",
        "/api/auth/refresh",
        "/api/auth/password-reset/request",
        "/api/auth/captcha/challenge",
        "/api/auth/forgot-password/reset",
        "/api/auth/status",
        "/api/oauth2/login-methods",
        "/api/oauth2/login-methods/",
        "/api/oauth2/providers",
        "/api/oauth2/providers/",
        "/api/oauth2/authorize",
        "/api/oauth2/authorize/",
        "/api/oauth2/callback",
        "/api/oauth2/callback/",
        "/api/oauth2/login-ticket/exchange",
        "/api/oauth2/login-ticket/exchange/",
        "/api/oauth2/two-factor/state",
        "/api/oauth2/two-factor/state/",
        "/api/oauth2/two-factor/verify",
        "/api/oauth2/two-factor/verify/",
        # SSE 端点与 ws-ticket / download-ticket 签发端点必须认证后才能访问，不列入公开路径。
        "/api/nodes/remote-desktop/sessions/verify",
        "/api/install/status",
        # 前端安装向导通过 /api/install/state（status 的别名视图）读取状态；
        # 两者必须同时公开，否则首次安装在没有任何账号时会卡在 401。
        "/api/install/state",
        "/api/install/initial-data",
        "/api/install/stream/sse",
        "/api/install/check-env",
        "/api/install/validate/admin",
        "/api/install/validate/basic-config",
        "/api/install/validate/database",
        "/api/install/validate/redis",
        "/api/install/validate/security",
        "/api/install/test-email",
        "/api/install/validate/external-services",
        "/api/install/complete",
        "/api/container-images/registry-auth",
        # 一次性、短期 Host enrollment token；视图绑定 CSR、Host instance、
        # capability challenge 与 Agent digest allowlist，不接受 JWT 替代。
        "/api/runtime/enroll",
        "/api/plugins/login-methods",
        "/api/plugins/login-methods/",
        # MCP 开放接口：
        # - token 端点是机器通道（client_secret / authorization_code），无登录 JWT；
        #   安全由凭据校验、PKCE 与限流保障。
        # - well-known 元数据是 RFC 9728/8414 只读发现端点（AllowAny）。
        # step-up 的 ticket/check/approve/deny 保持登录态鉴权（视图依赖 request.user_id）。
        "/api/oauth/token",
        "/api/oauth/token/",
        "/.well-known/oauth-protected-resource",
        "/.well-known/oauth-authorization-server",
    }
    # 注意：/api/oauth/mcp/stepup/{ticket,check,approve,deny} 刻意不放白名单，
    # 它们依赖 JWT 解析填充的登录态主体身份（视图读取 request.user_id）。

    def process_request(self, request):
        """通过下载票据、特殊路由豁免或 JWT 认证传入请求，并记录鉴权耗时。"""
        import time as _time
        from src.apps.performance.diagnostics import get_current_trace

        started = _time.monotonic()
        try:
            return self._process_request_impl(request)
        finally:
            trace = get_current_trace()
            if trace is not None:
                trace.django_auth_ms += (_time.monotonic() - started) * 1000.0

    def _process_request_impl(self, request):
        """通过下载票据、特殊路由豁免或 JWT 认证传入请求。

        Args:
            request: 传入的 Django HTTP 请求。

        Returns:
            认证或账户状态校验失败时返回错误 JSON 响应；放行时返回 ``None``。
        """
        # 请求身份字段是 HTTP/插件边界的固定契约，未认证请求明确为 None。
        request.jwt_payload = None
        request._verified_bearer = None
        if self._authenticate_download_ticket(request):
            return
        # 这些路径不接受 JWT，由目标视图使用控制面 HMAC 严格认证。
        if request.path_info in self.INTERNAL_HMAC_PATHS:
            return
        # pip 网关内部桥：调用方为 Go 网关（X-Tenon-Gateway-Secret），
        # 视图自行校验密钥，缺密钥一律返回 403（fail-closed）。
        if self._is_package_proxy_bridge_route(request.path_info):
            return
        # LLM 中转：跨进程客户端（workspace 容器）携带绑定供应商的一次性票据而非 JWT，
        # 必须由视图自行校验并消费。
        if self._is_llm_relay_route(request.path_info, request.method):
            return
        if (
            request.path_info in self.PUBLIC_PATHS
            or self._is_public_plugin_route(request.path_info, request.method)
            or self._is_s3_object_ticket_route(request.path_info)
            or self._is_plugin_stream_ticket_route(
                request.path_info,
                request.GET.get('ws_ticket', ''),
            )
            or self._is_builtin_stream_ticket_route(
                request.path_info,
                request.method,
                request.GET.get('ws_ticket', ''),
            )
        ):
            return

        auth_header = request.META.get('HTTP_AUTHORIZATION', '')
        token = ''
        if auth_header.startswith('Bearer '):
            token = auth_header.split(' ', 1)[1].strip()
        if not token:
            return api_fail(
                message=i18n_text(MSG_TOKEN_MISSING, fallback="账户未登录"),
                code="TOKEN_MISSING",
                http_status=401,
            )

        try:
            payload = verify_token(token, token_type='access')
        except TokenExpired:
            return api_fail(
                message=i18n_text(MSG_TOKEN_EXPIRED, fallback="令牌已过期"),
                code="TOKEN_EXPIRED",
                http_status=401,
            )
        except TokenBlacklisted:
            return api_fail(
                message=i18n_text(MSG_TOKEN_REVOKED, fallback="令牌已被撤销"),
                code="TOKEN_REVOKED",
                http_status=401,
            )
        except (TokenInvalid, TokenTypeMismatch):
            return api_fail(
                message=i18n_text(MSG_TOKEN_INVALID, fallback="令牌无效"),
                code="TOKEN_INVALID",
                http_status=401,
            )
        except TokenBackendUnavailable:
            return api_fail(
                message="认证状态服务暂不可用",
                code="AUTH_BACKEND_UNAVAILABLE",
                http_status=503,
            )

        if not payload.is_node and self._is_plugin_static_route(request.path_info):
            from src.apps.plugin.core.static_access_cache import verify_static_user_and_session

            # verify_token has already checked JTI, revocation and the account
            # in one authoritative session join. Legacy JWTs still require a
            # fresh account lookup; never trust cross-request cached identity.
            state = getattr(payload, "session_user_disabled", None)
            if getattr(payload, "session_id", None) and type(state) is bool:
                allowed, err_code = not state, "ACCOUNT_DISABLED" if state else ""
            else:
                allowed, err_code = verify_static_user_and_session(payload.user_id, payload.session_id)
            if not allowed:
                if err_code == "ACCOUNT_DISABLED":
                    return api_fail(
                        message=i18n_text(MSG_ACCOUNT_DISABLED, fallback="账户已被禁用，请联系管理员"),
                        code="ACCOUNT_DISABLED",
                        http_status=403,
                    )
                if err_code == "TOKEN_REVOKED":
                    return api_fail(
                        message=i18n_text(MSG_TOKEN_REVOKED, fallback="令牌已被撤销"),
                        code="TOKEN_REVOKED",
                        http_status=401,
                    )
                return api_fail(
                    message=i18n_text(MSG_NOT_LOGGED_IN, fallback="登录状态已失效，请重新登录"),
                    code="NOT_AUTHENTICATED",
                    http_status=401,
                )
            lightweight_principal = AuthPrincipal.from_user(
                user_id=payload.user_id,
                username=payload.username or "",
            )
            self._attach_user_payload(request, payload, principal=lightweight_principal)
            from src.util.log_context import set_request_context
            token_set = set_request_context(
                request.request_id,
                request.path,
                payload.username or str(payload.user_id or "-"),
            )
            request._log_context_tokens.append(token_set)
            request._verified_bearer = VerifiedBearer(
                id(request), sha256(token.encode()).digest(), payload, request.principal,
            )
            return

        self._attach_user_payload(request, payload)
        from src.util.log_context import set_request_context
        token_set = set_request_context(
            request.request_id,
            request.path,
            payload.username or str(payload.user_id or payload.node_uuid or "-"),
        )
        request._log_context_tokens.append(token_set)

        if payload.is_node:
            if request.path_info not in self.NODE_ALLOWED_PATHS and not self._is_node_file_manager_download(request.path_info):
                return api_fail(
                    message=i18n_text(MSG_ILLEGAL_ACCESS, fallback="非法访问"),
                    http_status=403,
                )
            return

        user_state = getattr(payload, "session_user_disabled", None)
        if not getattr(payload, "session_id", None) or type(user_state) is not bool:
            user_state = self._resolve_user_state(payload.user_id)
        if user_state is None:
            return api_fail(
                message=i18n_text(MSG_NOT_LOGGED_IN, fallback="登录状态已失效，请重新登录"),
                code="NOT_AUTHENTICATED",
                http_status=401,
            )
        if user_state:
            return api_fail(
                message=i18n_text(MSG_ACCOUNT_DISABLED, fallback="账户已被禁用，请联系管理员"),
                code="ACCOUNT_DISABLED",
                http_status=403,
            )
        request._verified_bearer = VerifiedBearer(
            id(request), sha256(token.encode()).digest(), payload, request.principal,
        )

    @staticmethod
    def _attach_user_payload(request, payload, *, principal=None):
        """向请求对象挂载已验证的令牌身份、用户包装器、主体与请求上下文。

        Args:
            request: 待填充的 Django HTTP 请求。
            payload: 已验证的 ``TokenPayload`` 实例。
        """
        from src.apps.auth.service import build_principal_from_payload
        from src.apps.core.contracts.context import RequestContext
        request.jwt_payload = payload
        request.user_id = payload.user_id
        request.username = payload.username
        request.is_node = payload.is_node
        request.node_uuid = payload.node_uuid
        request.user = SimpleUser.from_payload(payload)
        request.principal = principal if principal is not None else build_principal_from_payload(payload)
        request.context = RequestContext(
            request_id=request.request_id,
            principal=request.principal,
            ip=request.META.get("REMOTE_ADDR", ""),
            user_agent=request.META.get("HTTP_USER_AGENT", ""),
            locale=request.META.get("HTTP_ACCEPT_LANGUAGE", "zh-hans").split(",", 1)[0] or "zh-hans",
            trace_id=request.request_id,
        )

    @staticmethod
    def _is_download_ticket_allowed_path(path: str) -> bool:
        """限制 ``download_ticket`` 仅可用于只读下载/静态资源端点。

        Args:
            path: 待检查的请求路径。

        Returns:
            允许使用下载票据时返回 True，否则返回 False。
        """
        return is_download_ticket_path_allowed(path)

    def _authenticate_download_ticket(self, request) -> bool:
        """尝试使用一次性下载票据认证只读请求。

        Args:
            request: 传入的 Django HTTP 请求。

        Returns:
            有效票据完成认证时返回 True，否则返回 False。
        """
        if str(request.method or "").upper() not in ("GET", "HEAD"):
            return False
        if not self._is_download_ticket_allowed_path(request.path_info):
            return False
        ticket = request.GET.get('download_ticket', '').strip()
        if not ticket:
            return False
        ticket_payload = consume_download_ticket(ticket)
        if not ticket_payload:
            return False
        bound_path = str(ticket_payload.get("path") or "").strip()
        if bound_path and bound_path.rstrip("/") != str(request.path_info or "").rstrip("/"):
            return False
        # 受保护产物要求精确的一次性路径绑定凭证；旧版未绑定浏览器票据仍兼容原路由。
        if is_registered_download_stream_path(request.path_info) and (bound_path != request.path_info or not verify_guarded_stream_download_ticket(ticket,ticket_payload,request.path_info)):
            return False
        try:
            user_id = int(ticket_payload.get("user_id") or 0)
        except (TypeError, ValueError):
            return False
        # 下载票据认证同样要确认用户未被禁用。
        user_state = self._resolve_user_state(user_id)
        if user_state is None:
            return False
        if user_state:
            return False
        payload = TokenPayload(
            jti=f"download-ticket:{ticket}",
            user_id=user_id,
            username=str(ticket_payload.get("username") or ""),
            token_type="download",
            is_node=False,
            node_uuid=None,
            iat=0,
            exp=0,
        )
        from src.apps.auth.service import build_principal_from_ticket
        self._attach_user_payload(request, payload, principal=build_principal_from_ticket(user_id, payload.username))
        return True

    @staticmethod
    def _resolve_user_state(user_id) -> bool | None:
        """查询用户账户是否存在及是否被禁用。

        Args:
            user_id: 用户账户主键。

        Returns:
            用户存在且已禁用时返回 True，正常启用返回 False，不存在或查询失败返回 ``None``。
        """
        try:
            from src.apps.user_manager.models import User
            return User.objects.filter(id=user_id).values_list("disable", flat=True).first()
        except Exception:
            return None

    @staticmethod
    def _is_node_file_manager_download(path: str) -> bool:
        """判断 ``path`` 是否指向节点文件管理器下载端点。

        Args:
            path: 待检查的请求路径。

        Returns:
            属于节点文件下载路由时返回 True，否则返回 False。
        """
        return path.startswith("/api/nodes/") and "/files/download/" in path

    @staticmethod
    def _is_plugin_stream_ticket_route(path: str, ticket: str) -> bool:
        """仅放行带票据的插件 SSE 路径，由专用视图完成一次性校验。

        Args:
            path: 待检查的请求路径。
            ticket: ``ws_ticket`` 查询参数值。

        Returns:
            匹配插件 SSE 流且票据非空时返回 True。
        """
        prefix = "/api/plugins/"
        marker = "/streams/"
        suffix = "/sse"
        if not str(ticket or '').strip():
            return False
        if not path.startswith(prefix) or not path.endswith(suffix):
            return False
        route_body = path[len(prefix):-len(suffix)]
        plugin_id, separator, stream_id_local = route_body.partition(marker)
        return bool(
            separator == marker
            and plugin_id
            and '/' not in plugin_id
            and stream_id_local
        )

    _BUILTIN_STREAM_TICKET_PATTERNS = (
        re.compile(r"^/api/nodes/system-maintenance/operations/[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}/stream$"),
        re.compile(r"^/api/nodes/system-logs/follows/[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}/sse$"),
        re.compile(r"^/api/cluster-maintenance-runs/[0-9a-fA-F]{8}-(?:[0-9a-fA-F]{4}-){3}[0-9a-fA-F]{12}/stream/sse$"),
        re.compile(r"^/api/plugins/runtime-events/stream$"),
        re.compile(r"^/api/audit/terminal-records/live/sse$"),
    )

    @staticmethod
    def _is_plugin_static_route(path: str) -> bool:
        parts = str(path or "").split("/", 5)
        return (
            len(parts) >= 5
            and parts[1] == "api"
            and parts[2] == "plugins"
            and bool(parts[3])
            and parts[4] == "static"
        )

    @classmethod
    def _is_builtin_stream_ticket_route(cls, path: str, method: str, ticket: str) -> bool:
        """仅放行带一次性 ``ws_ticket`` 的内置 SSE 流端点。

        目标视图负责严格消费票据并鉴权。

        Args:
            path: 待检查的请求路径。
            method: HTTP 方法名。
            ticket: ``ws_ticket`` 查询参数值。

        Returns:
            匹配内置 SSE 路径且为携带非空票据的 GET 请求时返回 True。
        """
        if str(method or "").upper() != "GET" or not str(ticket or "").strip():
            return False
        normalized = str(path or "")
        return any(pattern.fullmatch(normalized) for pattern in cls._BUILTIN_STREAM_TICKET_PATTERNS)

    @staticmethod
    def _is_package_proxy_bridge_route(path: str) -> bool:
        """判断是否为 pip 中央代理网关内部桥端点。

        调用方为 Go 网关（持 ``X-Tenon-Gateway-Secret``），无 JWT。此处放行仅
        代表跳过 JWT 校验，``gateway_bridge`` 视图必须校验密钥，缺失或错误一律返回 403。

        Args:
            path: 请求路径。

        Returns:
            命中内部桥三端点之一时返回 True。
        """
        return str(path or "") in {
            "/api/package-proxy/internal/authorize",
            "/api/os-package-proxy/internal/authorize",
            "/api/os-package-proxy/internal/resolve-path",
            "/api/package-proxy/internal/project-files",
            "/api/package-proxy/internal/resolve-file",
        }

    @staticmethod
    def _is_llm_relay_route(path: str, method: str = "GET") -> bool:
        """判断是否为 LLM 中转端点。

        中转面向跨进程客户端（workspace 容器内的 code-server），其持有的是绑定单个
        供应商的一次性票据而非 JWT。放行仅代表跳过 JWT 校验，视图层仍须通过
        ``consume_relay_ticket`` 消费票据，缺失或无效一律返回 401。

        Args:
            path: 请求路径。
            method: HTTP 方法；仅 POST 可能命中。

        Returns:
            命中 LLM 中转 POST 端点时返回 True。
        """
        if str(method or "").upper() != "POST":
            return False
        return str(path or "").startswith("/api/llm/relay/")

    @staticmethod
    def _is_s3_object_ticket_route(path: str) -> bool:
        """判断是否为 S3 本地模式票据代理端点。

        本地文件系统模式（S3 未配置或降级）无法签发预签名 URL，改由 Panel 签发
        HMAC 票据供浏览器/节点直连，同属“票据即凭证”模型。放行仅代表跳过 JWT 校验，
        视图仍须通过 ``verify_ticket`` 校验票据，缺失、无效、过期或篡改一律返回 403。

        Args:
            path: 请求路径。

        Returns:
            ``path`` 以 S3 对象代理前缀开头时返回 True。
        """
        return str(path or "").startswith("/api/s3/storage/object/")

    @staticmethod
    def _is_public_plugin_route(path: str, method: str = "GET") -> bool:
        """判断插件 HTTP 路由是否声明了公开访问或签名 webhook 鉴权。

        Args:
            path: 待检查的请求路径。
            method: HTTP 方法名。

        Returns:
            匹配的插件路由允许匿名或签名 webhook 访问时返回 True。
        """
        prefix = "/api/plugins/"
        if not path.startswith(prefix):
            return False
        rest = path[len(prefix):].strip("/")
        parts = rest.split("/", 1)
        if len(parts) < 2:
            return False
        plugin_id, route_path = parts[0], parts[1]
        try:
            from src.apps.plugin.api.plugin_api import (
                _ensure_plugin_api_routes_registered,
                _match_plugin_route,
            )
            routes = _ensure_plugin_api_routes_registered(plugin_id, route_path)
        except Exception:
            return False
        request_method = str(method or "").upper()
        for route in routes:
            if _match_plugin_route(route.get('path'), route_path) is None:
                continue
            methods = {
                str(value or "").upper()
                for value in route.get('methods', [])
            }
            if (
                route.get('required_permission') == 'allowAny'
                and request_method in methods
            ):
                return True
            if (
                route.get('authentication') == 'signed_webhook'
                and request_method == 'POST'
                and 'POST' in methods
            ):
                return True
        return False
