"""DRF 视图 — LLM 连接器 API。

替代原 plugins/llm-core/backend/__init__.py 中的 api_connectors / api_models。
路由: /api/llm/
"""
from __future__ import annotations

from rest_framework.decorators import api_view, permission_classes
from rest_framework.permissions import BasePermission, IsAuthenticated
from rest_framework.request import Request
from rest_framework.response import Response

from src.apps.core.llm.registry import connector_registry
from src.apps.setting.util.Config import loadConfig


_LLM_ADMIN_PERMISSIONS: tuple[str, ...] = (
    "llm.provider.read",
    "llm.provider.manage",
    "setting.manage",
)
_LLM_CATALOG_PERMISSIONS: tuple[str, ...] = (
    *_LLM_ADMIN_PERMISSIONS,
    "guard.policy.manage",
)


def _has_any_permission(user, codes: tuple[str, ...]) -> bool:
    """判断用户是否持有给定权限码中的任意一个。"""
    try:
        from src.apps.core.authz.service import default_authorization_service as authz

        if authz.is_superuser(user):
            return True
        return any(authz.check_user_permission(user, code) for code in codes)
    except Exception:
        return False


class HasChangeSettingsPermission(BasePermission):
    """限制 LLM 连接器管理接口只能由 LLM 管理员或系统设置管理员访问。"""

    def has_permission(self, request, view) -> bool:
        """请求用户具备任一 LLM 管理权限码时放行。"""
        user = request.user
        if user is None:
            return False
        return _has_any_permission(user, _LLM_ADMIN_PERMISSIONS)


class HasLlmCatalogPermission(BasePermission):
    """LLM 供应商/模型只读选项端点权限。

    下拉选项同时服务于设置中心（``setting.manage``）、LLM 管理
    （``llm.provider.*``）与 Guard 审批策略里的 AI 评估配置
    （``guard.policy.manage``），任一权限成立即可读取展示字段目录。
    """

    def has_permission(self, request, view) -> bool:
        """请求用户具备任一 LLM 目录权限码时放行。"""
        user = request.user
        if user is None:
            return False
        return _has_any_permission(user, _LLM_CATALOG_PERMISSIONS)


def _request_payload(request: Request) -> dict:
    """从 GET query 或 POST body 提取 payload。"""
    if request.method == "GET":
        return dict(request.query_params or {})
    return dict(request.data or {})


@api_view(["GET", "POST"])
@permission_classes([HasChangeSettingsPermission])
def connectors(request: Request) -> Response:
    """获取 LLM 连接器列表。"""
    payload = _request_payload(request)
    include_disabled = _as_bool(payload.get("include_disabled", False))
    result = connector_registry.list_response(include_disabled=include_disabled)
    connectors = result["connectors"]
    options = [_connector_option_public(item) for item in connectors if item.get("enabled", True)]
    return Response({
        "ok": True,
        "items": options,
        "options": options,
        "connectors": connectors,
        "count": len(options),
    })


@api_view(["GET", "POST"])
@permission_classes([HasChangeSettingsPermission])
def models(request: Request) -> Response:
    """获取模型列表。"""
    payload = _request_payload(request)
    result = connector_registry.list_models(payload)
    return Response(result)


@api_view(["POST"])
@permission_classes([IsAuthenticated])
def complete(request: Request) -> Response:
    """行内补全：把编辑器上下文交给模型，返回可直接插入的文本。

    该端点面向所有已登录用户（编辑器是通用能力，不能要求系统设置管理员权限），
    但受全局开关 `editor_assist.enable` 约束，默认关闭。补全失败一律返回
    `ok=False`，不抛 5xx，避免前端需要处理异常分支。
    """
    from src.apps.core.llm.complete import CompletionRequest, complete as run_completion
    from src.apps.core.llm.serializers import CompletionRequestSerializer

    # loadConfig 为模块级导入（见文件头部）：函数内 import 会在 URLConf 懒加载
    # 窗口期捕获测试 monkeypatch 的替身并永久绑定，污染后续全部测试的 schema。
    assist = getattr(loadConfig(), "editor_assist", None)
    if assist is None or not bool(getattr(assist, "enable", False)):
        return Response({"ok": False, "code": "DISABLED", "message": "编辑器 AI 补全未启用"})

    serializer = CompletionRequestSerializer(data=request.data)
    serializer.is_valid(raise_exception=True)
    validated = serializer.validated_data

    result = run_completion(
        CompletionRequest(
            language=validated["language"],
            prefix=validated["prefix"],
            suffix=validated.get("suffix", ""),
            context_key=validated.get("context_key", ""),
        ),
        # `editor_assist.connector` 存的是供应商标识（provider_key），
        # 不再是连接器 id——供应商是宿主级的唯一配置来源。
        provider_key=str(getattr(assist, "connector", "") or ""),
        model_name=str(getattr(assist, "model", "") or ""),
        # 配置单位为秒，补全服务内部按毫秒计超时
        timeout_ms=int(round(float(getattr(assist, "timeout_s", 3.0) or 3.0) * 1000)),
        # 思考档位由服务端配置决定，编辑器端无需（也无法）在请求里覆盖
        thinking_mode=str(getattr(assist, "thinking_mode", "") or "auto"),
    )
    if not result.ok:
        return Response({
            "ok": False,
            "code": "COMPLETION_FAILED",
            "message": result.error,
            "latency_ms": result.latency_ms,
        })
    return Response({
        "ok": True,
        "text": result.text,
        "cached": result.cached,
        "latency_ms": result.latency_ms,
    })


@api_view(["GET"])
@permission_classes([IsAuthenticated])
def completion_config(request: Request) -> Response:
    """返回行内补全的前端可用配置。

    只暴露启用状态与超时/上下文预算等非敏感参数，不含连接器标识与模型名，
    避免普通用户借此探测系统使用的模型。未启用时 `enabled=False`，
    前端据此不注册 provider，也不发任何补全请求。
    """
    # 必须用 loadConfig() 读库：裸 `Config()` 只含代码默认值，用户在设置页
    # 保存的启用开关与预算参数永远不生效（回归自既有断链）。
    assist = getattr(loadConfig(), "editor_assist", None)
    enabled = bool(getattr(assist, "enable", False)) if assist is not None else False
    if not enabled:
        return Response({"enabled": False})
    return Response({
        "enabled": True,
        # 单位为秒（与 editor_assist 配置一致），由编辑器端换算毫秒使用
        "timeout_s": round(float(getattr(assist, "timeout_s", 3.0) or 3.0), 2),
        "max_prefix_lines": int(getattr(assist, "max_prefix_lines", 60) or 60),
        "debounce_s": round(float(getattr(assist, "debounce_s", 0.35) or 0.35), 2),
    })


def _connector_option_public(connector: dict) -> dict:
    """构建连接器选项（与原 llm-core 响应格式一致）。"""
    connector_id = str(connector.get("id") or connector.get("connector_id") or "").strip()
    name = str(connector.get("name") or "").strip() or connector_id
    status_parts = []
    if not connector.get("enabled", True):
        status_parts.append("已禁用")
    if not connector.get("configured", True):
        status_parts.append("未配置")
    suffix = f"（{' / '.join(status_parts)}）" if status_parts else ""
    return {
        "title": f"{name}{suffix}",
        "value": connector_id,
        "id": connector_id,
        "name": name,
        "plugin_id": connector.get("plugin_id", ""),
        "enabled": bool(connector.get("enabled", True)),
        "configured": bool(connector.get("configured", True)),
        "missing_config": list(connector.get("missing_config") or []),
    }


def _as_bool(value, *, default: bool = False) -> bool:
    """把查询参数值解释为布尔：None 取默认值，其余按常见真值字面量判断。"""
    if value is None:
        return default
    if isinstance(value, bool):
        return value
    return str(value).strip().lower() in {"1", "true", "yes", "on"}


# 供应商是宿主级能力：端点、加密凭据、模型目录都只有一份，Agent 对话、
# 行内补全、终端审计、workspace AI 共用。凭据永不下发明文。


def _provider_option(provider) -> dict:
    """供应商的下拉选项（用于设置页的 remote_options）。"""
    suffix = "" if provider.enabled else "（已停用）"
    label = provider.display_name or provider.provider_key
    return {
        "title": f"{label}{suffix}",
        "name": label,
        "value": provider.provider_key,
        "id": provider.provider_key,
        "display_name": provider.display_name,
        "enabled": bool(provider.enabled),
        "is_default": bool(provider.is_default),
        "model_count": len(provider.model_catalog or []),
    }


@api_view(["GET"])
@permission_classes([HasLlmCatalogPermission])
def providers(request: Request) -> Response:
    """列出全部供应商，供设置页下拉使用。

    只返回展示字段，不含 `base_url` 与凭据——设置页只需要选一个供应商，
    不需要看到内部端点。
    """
    from src.apps.core.llm.providers import LLMProviderRepository

    options = [_provider_option(item) for item in LLMProviderRepository.list_all()]
    return Response({"ok": True, "options": options, "items": options, "count": len(options)})


@api_view(["GET"])
@permission_classes([HasLlmCatalogPermission])
def provider_models(request: Request) -> Response:
    """列出某个供应商目录里的模型，供「模型」下拉联动使用。

    查询参数 ``provider_key`` 为空时返回空列表：配置页还没选供应商就不该
    预览「默认供应商」的模型——那会让用户以为模型凭空出现。运行时的
    留空回退语义（用默认供应商）只属于调用方，不属于这个配置下拉。
    """
    from src.apps.core.llm.providers import LLMProviderRepository

    provider_key = str(request.query_params.get("provider_key") or "").strip()
    if not provider_key:
        return Response({"ok": True, "options": [], "items": [], "count": 0})
    provider = LLMProviderRepository.get(provider_key)
    if provider is None:
        return Response({"ok": True, "options": [], "items": [], "count": 0})

    options = []
    for entry in provider.enabled_models():
        name = str(entry.get("name") or "").strip()
        if not name:
            continue
        label = str(entry.get("display_name") or name)
        window = entry.get("context_window")
        hint = f" · 上下文 {window}" if isinstance(window, int) and window > 0 else ""
        options.append({
            "title": f"{label}{hint}",
            "name": label,
            "value": name,
            "id": name,
            "context_window": window if isinstance(window, int) else 0,
        })
    return Response({"ok": True, "options": options, "items": options, "count": len(options)})


# 这三个视图用 Django 原生 View 而不是 DRF：流式响应需要
# StreamingHttpResponse，DRF 的 Response 会把整个 body 缓冲完再返回。
# 鉴权也不走 DRF 的 IsAuthenticated——跨进程客户端（workspace 容器）
# 拿的是一次性票据而不是 JWT。


from django.http import HttpRequest, JsonResponse, StreamingHttpResponse
from django.views import View


def _relay_error_response(error: "RelayError", client_format):
    """把中转错误渲染成客户端协议的错误响应。"""
    from src.apps.core.llm.dialect import StreamError, error_envelope

    payload = error_envelope(
        StreamError(message=error.message, type="relay_error"),
        client_format,
        error.status,
    )
    return JsonResponse(payload, status=error.status)


def _authorize_relay(request: HttpRequest):
    """校验中转请求的凭据。

    支持两种调用方：
    - 跨进程客户端：`X-LLM-Relay-Ticket` 提供票据（一次性票据或长会话票据）
    - 浏览器/同源调用：JWT（已由中间件写入 request.user）

    Returns:
        成功时返回票据（错误响应为 None），失败时返回错误响应（票据为 None）。
    """
    from src.apps.core.llm.relay import (
        RelayError,
        consume_relay_ticket,
        consume_session_ticket,
    )

    ticket_value = str(request.headers.get("X-LLM-Relay-Ticket") or "").strip()
    if ticket_value:
        # 先按一次性票据解析，失败再试长会话票据。两者用不同的缓存 key
        # 前缀，不会互相误认；先试一次性是因为它的语义更强（用完即毁）。
        ticket = consume_relay_ticket(ticket_value) or consume_session_ticket(ticket_value)
        if ticket is None:
            return None, JsonResponse(
                {"error": {"message": "中转票据无效或已过期", "type": "unauthorized"}},
                status=401,
            )
        return ticket, None

    user = getattr(request, "user", None)
    if user is not None and getattr(user, "is_authenticated", False):
        from src.apps.core.llm.relay import RelayTicket

        provider_key = str(request.headers.get("X-LLM-Provider-Key") or "").strip()
        if not provider_key:
            return None, JsonResponse(
                {"error": {"message": "缺少供应商标识", "type": "invalid_request"}},
                status=400,
            )
        return RelayTicket(
            provider_key=provider_key,
            user_id=int(getattr(user, "id", 0) or 0),
            purpose=str(request.headers.get("X-LLM-Purpose") or "chat"),
        ), None

    return None, JsonResponse(
        {"error": {"message": "需要认证", "type": "unauthorized"}},
        status=401,
    )


class LLMRelayView(View):
    """统一中转端点。

    路径形如 `/api/llm/relay/v1/chat/completions`：`v1/...` 部分决定客户端
    说的是哪种协议，供应商与上游地址由票据绑定的 `provider_key` 决定。
    """

    #: CSRF 由全局设置禁用；票据本身就是一次性凭据。
    http_method_names = ["post", "options"]

    def post(self, request: HttpRequest, relay_path: str):
        """转发一次模型请求。"""
        from src.apps.core.llm.relay import (
            RelayError,
            forward_non_stream,
            forward_stream,
            prepare_relay,
            relay_format_for_path,
        )

        client_format = None
        try:
            client_format = relay_format_for_path(relay_path)
            ticket, error_response = _authorize_relay(request)
            if error_response is not None:
                return error_response

            prepared = prepare_relay(
                provider_key=ticket.provider_key,
                client_format=client_format,
                request_body=request.body,
                # 溯源字段只能来自票据：中转请求不在宿主 HTTP 认证上下文里，
                # 不传这些字段的话用量记账与审计都拿不到归属。
                user_id=ticket.user_id,
                session_key=ticket.session_key,
                purpose=ticket.purpose,
            )
            if prepared.stream:
                response = StreamingHttpResponse(
                    forward_stream(prepared),
                    content_type="text/event-stream",
                )
                response["Cache-Control"] = "no-cache"
                response["X-Accel-Buffering"] = "no"
                return response
            status, payload = forward_non_stream(prepared)
            return JsonResponse(payload, status=status)
        except RelayError as error:
            if client_format is None:
                from src.apps.core.llm.dialect import Format

                client_format = Format.OPENAI_CHAT
            return _relay_error_response(error, client_format)
