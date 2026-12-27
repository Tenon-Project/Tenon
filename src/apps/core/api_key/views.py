"""api_key HTTP 视图层。

职责边界：serializer / permission / service / response。所有业务规则
（2FA 严格校验、subject 状态、scope 收窄、IDOR 过滤）收口在
``services/management.py`` 与 ``api/oauth.py``，视图只做：

- ``api_permission(manageOpenApi)`` 权限门（管理面路由）；
- ``ManagementError`` / ``OAuthError`` → 统一信封映射（status + code）；
- well-known metadata 为 AllowAny 只读端点（RFC 9728 / 8414）。

OAuth 错误映射保持 **不区分细节**（invalid_client / invalid_grant 等
RFC 6749 错误码，防枚举）；HTTP 状态沿用 ``OAuthError.http_status``。
"""
from __future__ import annotations

from django.http import HttpRequest, HttpResponse, JsonResponse
from rest_framework.permissions import AllowAny

from src.apps.core.api_key.api import oauth as oauth_service
from src.apps.core.api_key.permissions import MANAGE_OPEN_API
from src.apps.core.api_key.serializers import (
    ApiKeyCallsQuerySerializer,
    ApiKeyCreateSerializer,
    ApiKeyGrantSerializer,
    ApiKeyListQuerySerializer,
    ApiKeyRotateSerializer,
    StepUpCheckQuerySerializer,
    StepUpTicketSerializer,
)
from src.apps.core.api_key.services import management
from src.apps.permission_manager.util.api_permission import api_permission
from src.util.drf_views import SerializerAPIView
from src.util.i18n_tools import i18n_text
from src.util.logger import Log
from src.util.response_serializers import api_fail, api_success


def _management_error_response(exc: management.ManagementError):
    """管理面业务错误 → 统一信封（code 即分支键，message 已本地化）。"""
    return api_fail(
        message=exc.message,
        code=exc.code,
        http_status=exc.http_status,
    )


def _oauth_error_response(exc: oauth_service.OAuthError) -> HttpResponse:
    """RFC 6749 错误：OAuth token 端点按规范走 JSON 错误体（不用业务信封）。

    ``error`` 遵循 OAuth2 错误码；``error_description`` 为脱敏说明。
    token 端点的 WWW-Authenticate（invalid_client）按 RFC 6750 §3 带在
    401 响应上，便于标准客户端识别。
    """
    payload = {
        "error": exc.code,
        "error_description": exc.description,
    }
    response = JsonResponse(payload, status=exc.http_status)
    if exc.code == "invalid_client" and exc.http_status == 401:
        response["WWW-Authenticate"] = 'Bearer error="invalid_client"'
    return response


class ApiKeyListCreateAPIView(SerializerAPIView):
    """凭据列表（GET）与创建（POST，2FA 强制）。"""

    request_serializer_classes = {"post": ApiKeyCreateSerializer}
    query_serializer_classes = {"get": ApiKeyListQuerySerializer}
    authentication_classes = []
    permission_classes = [AllowAny]  # 权限由 api_permission 装饰器裁定

    @api_permission(MANAGE_OPEN_API)
    def get(self, request):
        """分页获取凭据列表，支持搜索与状态筛选。"""
        params = getattr(request, "validated_query_params", {}) or {}
        try:
            data = management.list_keys(
                request,
                page=int(params.get("page") or 1),
                page_size=int(params.get("pageSize") or 20),
                q=str(params.get("q") or ""),
                status=str(params.get("status") or ""),
            )
        except management.ManagementError as exc:
            return _management_error_response(exc)
        return api_success(data)

    @api_permission(MANAGE_OPEN_API)
    def post(self, request):
        """创建新凭据，请求须携带 2FA 验证码。"""
        payload = request.validated_data
        try:
            data = management.create(
                request,
                {
                    "code": payload.get("code"),
                    "name": payload.get("name"),
                    "subject_user_id": payload.get("subject_user_id"),
                    "risk_max": payload.get("risk_max"),
                    "rate_limit": payload.get("rate_limit"),
                    "rate_window_seconds": payload.get("rate_window_seconds"),
                    "max_concurrent": payload.get("max_concurrent"),
                    "expires_at": payload.get("expires_at") or "",
                    "redirect_uri": payload.get("redirect_uri") or "",
                },
            )
        except management.ManagementError as exc:
            return _management_error_response(exc)
        return api_success(data, http_status=201)


class ApiKeyDetailAPIView(SerializerAPIView):
    """凭据详情（只读目录信息，永不含 hash/明文）。"""

    authentication_classes = []
    permission_classes = [AllowAny]

    @api_permission(MANAGE_OPEN_API)
    def get(self, request, key_id: str):
        """按 ID 获取凭据详情（只读目录信息）。"""
        try:
            data = management.detail(request, key_id)
        except management.ManagementError as exc:
            return _management_error_response(exc)
        return api_success(data)


class ApiKeyCallsAPIView(SerializerAPIView):
    """凭据工具调用记录（近 N 条，供排障/审计复核）。"""

    query_serializer_classes = {"get": ApiKeyCallsQuerySerializer}
    authentication_classes = []
    permission_classes = [AllowAny]

    @api_permission(MANAGE_OPEN_API)
    def get(self, request, key_id: str):
        """获取凭据最近的工具调用记录，供排障与审计复核。"""
        params = getattr(request, "validated_query_params", {}) or {}
        try:
            rows = management.call_history(request, key_id, limit=int(params.get("limit") or 50))
        except management.ManagementError as exc:
            return _management_error_response(exc)
        return api_success(rows)


class ApiKeyRotateAPIView(SerializerAPIView):
    """凭据轮换（2FA 强制；旧明文当场失效）。"""

    request_serializer_classes = {"post": ApiKeyRotateSerializer}
    authentication_classes = []
    permission_classes = [AllowAny]

    @api_permission(MANAGE_OPEN_API)
    def post(self, request, key_id: str):
        """轮换凭据明文，需 2FA 验证码；旧明文当场失效。"""
        payload = request.validated_data
        try:
            data = management.rotate(request, key_id, str(payload.get("code") or ""))
        except management.ManagementError as exc:
            return _management_error_response(exc)
        return api_success(data)


class ApiKeyRevokeAPIView(SerializerAPIView):
    """凭据吊销（不可恢复；幂等）。"""

    authentication_classes = []
    permission_classes = [AllowAny]

    @api_permission(MANAGE_OPEN_API)
    def post(self, request, key_id: str):
        """吊销凭据（幂等操作）。"""
        try:
            revoked = management.revoke(request, key_id)
        except management.ManagementError as exc:
            return _management_error_response(exc)
        return api_success({"revoked": bool(revoked)})


class ApiKeyGrantAPIView(SerializerAPIView):
    """``POST /api/api_keys/grants/``：非 MCP 通道 2FA grant 签发（自授权）。

    语义收口在 ``management.issue_grant``：请求者=执行主体、TOTP 严格
    模式（未绑定 fail-closed）、工具必须在请求者自身目录内。本端点只
    签发 grant——独立工具执行端点不在本迭代（CLI 通道服务级预留）。
    """

    request_serializer_classes = {"post": ApiKeyGrantSerializer}
    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request):
        """签发非 MCP 通道的 2FA grant（自授权），要求登录用户身份。"""
        # 登录身份硬前置：拒绝 download_ticket / node / anonymous（service 内再校验一次 fail-closed）。
        principal = getattr(request, "principal", None)
        user_id = int(getattr(request, "user_id") or 0)
        if user_id <= 0 or (principal is not None and principal.principal_type != "user"):
            return api_fail(message="需要登录", code="UNAUTHENTICATED", http_status=401)
        payload = request.validated_data
        try:
            data = management.issue_grant(
                request,
                code=str(payload.get("code") or ""),
                tool_name=str(payload.get("tool_name") or ""),
                args=dict(payload.get("args") or {}),
                client_id=str(payload.get("client_id") or ""),
            )
        except management.ManagementError as exc:
            return _management_error_response(exc)
        return api_success(data, http_status=201)


class OAuthTokenAPIView(SerializerAPIView):
    """签发 OAuth 访问令牌（``POST /api/oauth/token``，client_credentials / authorization_code）。

    MCP 资源专用授权服务器端点（全局静态路由 /api/oauth/*）。

    端点公开（客户端凭据即身份），不需要登录 JWT；按 RFC 6749 §5.2
    以 JSON 错误体返回 OAuth 错误码（外加业务信封之外的 WWW-Authenticate）。
    速率由 ``keys.authenticate`` 链路里的 ``check_rate_window`` 计数
    （超限 429 + Retry-After）；执行期并发由 MCP 边缘层 ``acquire_concurrent``
    持槽负责，两个面分开扣减不互相覆盖。
    """

    from src.apps.core.api_key.serializers import OAuthTokenSerializer

    request_serializer_classes = {"post": OAuthTokenSerializer}
    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request):
        """按 grant_type 换取访问令牌：client_credentials 或 authorization_code。"""
        payload = request.validated_data
        grant_type = str(payload.get("grant_type") or "")
        try:
            if grant_type == "client_credentials":
                data = oauth_service.client_credentials_token(
                    client_id=str(payload.get("client_id") or ""),
                    client_secret=str(payload.get("client_secret") or ""),
                    scope_requested=str(payload.get("scope") or ""),
                )
            elif grant_type == "authorization_code":
                data = oauth_service.exchange_authorization_code(
                    client_id=str(payload.get("client_id") or ""),
                    code=str(payload.get("code") or ""),
                    redirect_uri=str(payload.get("redirect_uri") or ""),
                    code_verifier=str(payload.get("code_verifier") or "") or None,
                )
            else:
                raise oauth_service.OAuthError("unsupported_grant_type", "未知 grant_type")
        except oauth_service.OAuthError as exc:
            return _oauth_error_response(exc)
        except Exception as exc:  # noqa: BLE001 - 兜底不泄漏堆栈详情
            Log.warning(f"[oauth] token 端点异常 grant_type={grant_type}: {exc}")
            return _oauth_error_response(
                oauth_service.OAuthError("server_error", "授权服务内部错误", http_status=500)
            )
        return JsonResponse(data, status=200)


class StepUpTicketAPIView(SerializerAPIView):
    """``POST /api/oauth/mcp/stepup/ticket``：预取 consent 会话票据。

    要求登录 **凭据 subject**（他人代同意拒绝）；返回
    ``{ticket, consent_url}``，MCP agent 把 consent_url 交给真人浏览器。
    """

    request_serializer_classes = {"post": StepUpTicketSerializer}
    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request):
        """为凭据 subject 预取 consent 会话票据，返回 ticket 与 consent_url。"""
        payload = request.validated_data
        principal = getattr(request, "principal", None)
        if not int(getattr(request, "user_id") or 0) or (
            principal is not None and principal.principal_type != "user"
        ):
            return JsonResponse(
                {"error": "invalid_request", "error_description": "需要登录后才能发起授权"},
                status=401,
            )
        try:
            ticket = oauth_service.create_stepup_session_ticket(
                request=request,
                client_id=str(payload.get("client_id") or ""),
                scope_requested=str(payload.get("scope") or ""),
                code_challenge=str(payload.get("code_challenge") or ""),
                redirect_uri=str(payload.get("redirect_uri") or ""),
                user_id=int(request.user_id),
            )
        except oauth_service.OAuthError as exc:
            return _oauth_error_response(exc)
        consent_url = f"/mcp/stepup?ticket={ticket}"
        return JsonResponse({"ticket": ticket, "consent_url": consent_url}, status=200)


class StepUpCheckAPIView(SerializerAPIView):
    """``GET /api/oauth/mcp/stepup/check``：consent 页载荷（不消费票据）。"""

    query_serializer_classes = {"get": StepUpCheckQuerySerializer}
    authentication_classes = []
    permission_classes = [AllowAny]

    def get(self, request):
        """按票据获取 consent 页载荷（不消费票据）。"""
        params = getattr(request, "validated_query_params", {}) or {}
        try:
            data = oauth_service.check_stepup_session(str(params.get("ticket") or ""), request)
        except oauth_service.OAuthError as exc:
            return _oauth_error_response(exc)
        return api_success(data)


class StepUpApproveAPIView(SerializerAPIView):
    """``POST /api/oauth/mcp/stepup/approve``：TOTP 批准并回跳。

    JSON 响应 ``{code, redirect}``——SPA consent 页拿到 redirect 后
    ``window.location.replace(redirect)`` 完成回跳（同源/回环均覆盖）。
    拒绝走 ``POST /api/oauth/mcp/stepup/deny``（同样消费票据，防重用）。
    """

    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request):
        """校验 TOTP 并批准 step-up 会话，返回回跳地址。"""
        body = request.data if isinstance(request.data, dict) else {}
        ticket = str(body.get("ticket") or "").strip()[:128]
        code = str(body.get("code") or "").strip()[:16]
        if not ticket or not code:
            return _oauth_error_response(
                oauth_service.OAuthError("invalid_request", "ticket 与 code 均必填")
            )
        try:
            data = oauth_service.approve_stepup_session(
                ticket=ticket,
                code=code,
                request=request,
            )
        except oauth_service.OAuthError as exc:
            return _oauth_error_response(exc)
        return JsonResponse(data, status=200)


class StepUpDenyAPIView(SerializerAPIView):
    """``POST /api/oauth/mcp/stepup/deny``：拒绝并作废票据。"""

    authentication_classes = []
    permission_classes = [AllowAny]

    def post(self, request):
        """拒绝 step-up 授权并消费作废票据。"""
        from src.util.ticketUtils import consume_ticket

        body = request.data if isinstance(request.data, dict) else {}
        ticket = str(body.get("ticket") or "").strip()[:128]
        # 消费即作废；不校验登录身份/2FA——拒绝是安全终态，宽口径无害
        # （票据本就只绑定 subject 身份，他人消费只能作废自己的会话）。
        consume_ticket("mcp_stepup", ticket)
        return JsonResponse({"status": "denied"}, status=200)


def _base_url(request: HttpRequest) -> str:
    """对外基址（scheme://host），元数据里的端点 URL 必须绝对。"""
    return str(request.build_absolute_uri("/")).rstrip("/")


class ProtectedResourceMetadataView(SerializerAPIView):
    """返回受保护资源元数据文档（``/.well-known/oauth-protected-resource``，RFC 9728）。"""

    authentication_classes = []
    permission_classes = [AllowAny]

    def get(self, request):
        """返回受保护资源元数据（RFC 9728）。"""
        base = _base_url(request)
        return JsonResponse(
            {
                "resource": f"{base}/api/mcp",
                "authorization_servers": [base],
                "scopes_supported": [
                    "mcp:read",
                    "mcp:write",
                    "mcp:danger",
                    "mcp:system",
                ],
                "resource_name": "Tenon MCP",
            },
            status=200,
        )


class AuthorizationServerMetadataView(SerializerAPIView):
    """返回授权服务器元数据文档（``/.well-known/oauth-authorization-server``，RFC 8414）。

    **无 ``registration_endpoint``**：客户端凭据（API Key）由面板管理面
    签发，不提供 RFC 7591 动态注册。不支持 refresh_token：step-up 短效
    token 过期后重新 consent 是有意设计（MCP 规范允许客户端中止）。
    """

    authentication_classes = []
    permission_classes = [AllowAny]

    def get(self, request):
        """返回授权服务器元数据（RFC 8414）。"""
        base = _base_url(request)
        return JsonResponse(
            {
                "issuer": base,
                # consent 入口是 SPA 页 /mcp/stepup?ticket=...（真人浏览器），
                # ticket 由 /api/oauth/mcp/stepup/ticket 端点预取。
                "authorization_endpoint": f"{base}/mcp/stepup",
                "token_endpoint": f"{base}/api/oauth/token",
                "grant_types_supported": ["client_credentials", "authorization_code"],
                "response_types_supported": ["code"],
                "code_challenge_methods_supported": ["S256"],
                "scopes_supported": [
                    "mcp:read",
                    "mcp:write",
                    "mcp:danger",
                    "mcp:system",
                ],
                "token_endpoint_auth_methods_supported": ["client_secret_post"],
                "service_documentation": f"{base}/api/docs",
            },
            status=200,
        )
