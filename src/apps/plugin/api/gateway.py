"""插件网关管理面与访问票据 API 视图（仅负责解析、鉴权、Guard 核销、服务调用与响应序列化）。"""
from __future__ import annotations

from collections.abc import Mapping

from rest_framework.request import Request
from rest_framework.response import Response
from rest_framework.views import APIView

from src.apps.permission_manager.util.api_permission import api_permission
from src.apps.core.guard.contracts import GuardDenied, ReceiptInvalid
from src.apps.plugin.api.gateway_serializers import (
    parse_policy_create,
    parse_policy_filter,
    parse_policy_patch,
    parse_revoke_request,
    parse_route_filter,
    parse_ticket_request,
)
from src.apps.plugin.services.gateway.authorization import (
    GatewayIntentExpiredError,
    issue_ticket,
    load_navigation_intent,
)
from src.apps.plugin.services.gateway.policies import (
    GATEWAY_POLICY_WRITE_KIND_ID,
    GATEWAY_ROUTE_REVOKE_KIND_ID,
    GatewayGuardChallengeError,
    admin_revoke_route,
    change_policy,
    consume_gateway_guard_receipt,
    create_policy,
    get_visible_policy,
    get_visible_route,
    list_visible_policies,
    list_visible_routes,
)
from src.plugin_sdk.errors import (
    PluginConflictError,
    PluginNotFoundError,
    PluginPermissionError,
    PluginRateLimitError,
    PluginUnavailableError,
    PluginValidationError,
)
from src.util.response_serializers import api_error, api_fail, api_success


PERM_GATEWAY_VIEW = "plugin.gateway.view"
PERM_GATEWAY_MANAGE = "plugin.gateway.manage"
PERM_GATEWAY_REVOKE = "plugin.gateway.revoke"


def _request_id(request: Request) -> str:
    """提取当前请求追踪 ID。"""
    try:
        rid = request._request.request_id
        if type(rid) is str and rid:
            return rid
    except AttributeError:
        pass
    return ""


def _actor_user_id(request: Request) -> int:
    """提取经过 Bearer JWT 验证的当前用户 ID；状态变更拒绝仅凭 Cookie 的请求。"""
    auth_header = str(request.META.get("HTTP_AUTHORIZATION") or "")
    if request.method in {"POST", "PUT", "PATCH", "DELETE"} and not auth_header.startswith("Bearer "):
        raise PluginPermissionError("状态变更请求必须携带 Bearer 认证头", details={"error_code": "bearer_required"})
    try:
        uid = request._request.user_id
    except AttributeError:
        uid = None
    if type(uid) is not int or uid <= 0:
        raise PluginPermissionError("未登录或身份无效", details={"error_code": "unauthenticated"})
    return uid


def _extract_body_mapping(request: Request) -> Mapping[str, object]:
    """安全解析 JSON 请求体映射。"""
    try:
        raw = request.data
    except Exception as exc:
        raise PluginValidationError("JSON 请求体解析失败") from exc
    if not isinstance(raw, Mapping):
        raise PluginValidationError("请求体必须是 JSON 对象")
    return raw


def _error_code_from_exc(exc: Exception, default_code: str) -> str:
    """从 SDK/领域异常提取稳定的业务错误码。"""
    try:
        details = exc.details  # type: ignore[attr-defined]
        if isinstance(details, Mapping):
            code = details.get("error_code")
            if type(code) is str and code:
                return code
    except AttributeError:
        pass
    return default_code


def _map_gateway_exception(request: Request, exc: Exception) -> Response:
    """将网关领域异常统一映射为符合 HTTP 状态码与契约信封的响应。"""
    req_id = _request_id(request)
    if isinstance(exc, GatewayIntentExpiredError):
        return api_fail(
            message=str(exc),
            code="intent_expired",
            error_code="intent_expired",
            request_id=req_id,
            http_status=410,
        )
    if isinstance(exc, GatewayGuardChallengeError):
        if exc.outcome == "approval":
            return api_success(data={"outcome": "approval", "guard_id": exc.guard_id},
                               request_id=req_id, http_status=202)
        return api_fail(
            message=str(exc),
            code="guard_challenge_required",
            error_code="guard_challenge_required",
            request_id=req_id,
            http_status=428,
            data={
                "outcome": exc.outcome,
                "challenge_id": exc.challenge_id,
                "guard_id": exc.guard_id,
            },
        )
    if isinstance(exc, (GuardDenied, ReceiptInvalid)):
        return api_fail(
            message=str(exc),
            code="guard_denied",
            error_code="guard_denied",
            request_id=req_id,
            http_status=403,
        )
    if isinstance(exc, PluginValidationError):
        code = _error_code_from_exc(exc, "validation_error")
        return api_error(
            message=str(exc),
            code=code,
            error_code=code,
            request_id=req_id,
            http_status=400,
        )
    if isinstance(exc, PluginNotFoundError):
        code = _error_code_from_exc(exc, "not_found")
        return api_error(
            message=str(exc),
            code=code,
            error_code=code,
            request_id=req_id,
            http_status=404,
        )
    if isinstance(exc, PluginPermissionError):
        code = _error_code_from_exc(exc, "permission_denied")
        status_code = 401 if code == "unauthenticated" else 403
        return api_fail(
            message=str(exc),
            code=code,
            error_code=code,
            request_id=req_id,
            http_status=status_code,
        )
    if isinstance(exc, PluginConflictError):
        code = _error_code_from_exc(exc, "conflict")
        return api_fail(
            message=str(exc),
            code=code,
            error_code=code,
            request_id=req_id,
            http_status=409,
        )
    if isinstance(exc, PluginRateLimitError):
        code = _error_code_from_exc(exc, "rate_limited")
        return api_fail(
            message=str(exc),
            code=code,
            error_code=code,
            request_id=req_id,
            http_status=429,
        )
    if isinstance(exc, PluginUnavailableError):
        code = _error_code_from_exc(exc, "service_unavailable")
        return api_fail(
            message=str(exc),
            code=code,
            error_code=code,
            request_id=req_id,
            http_status=503,
        )
    raise exc


class PolicyListView(APIView):
    """插件网关策略列表查询与创建视图。"""

    @api_permission(PERM_GATEWAY_VIEW)
    def get(self, request: Request) -> Response:
        """分页列出网关转发策略。"""
        try:
            dto = parse_policy_filter(request.query_params.dict())
            data = list_visible_policies(dto)
            return api_success(data=data, request_id=_request_id(request))
        except Exception as exc:
            return _map_gateway_exception(request, exc)

    @api_permission(PERM_GATEWAY_MANAGE)
    def post(self, request: Request) -> Response:
        """经 Guard 校验后创建网关转发策略。"""
        try:
            actor_id = _actor_user_id(request)
            body = dict(_extract_body_mapping(request))
            dto = parse_policy_create(body)
            receipt_token = str(request.META.get("HTTP_X_GUARD_RECEIPT") or "").strip() or None
            approval_ref = consume_gateway_guard_receipt(
                user_id=actor_id,
                kind_id=GATEWAY_POLICY_WRITE_KIND_ID,
                guard_payload={
                    "operation": "create",
                    "plugin_id": dto.owner_plugin_id,
                    "service": dto.service,
                    "allow_public": dto.allow_public,
                    "policy_id": None,
                    "mutation": body,
                },
                receipt_token=receipt_token,
            )
            created = create_policy(actor_id, dto, approval_ref=approval_ref)
            return api_success(data=created, http_status=201, request_id=_request_id(request))
        except Exception as exc:
            return _map_gateway_exception(request, exc)


class PolicyDetailView(APIView):
    """单条插件网关策略详情与更新视图。"""

    @api_permission(PERM_GATEWAY_VIEW)
    def get(self, request: Request, policy_id: str) -> Response:
        """查询单条策略详情。"""
        try:
            detail = get_visible_policy(policy_id)
            return api_success(data=detail, request_id=_request_id(request))
        except Exception as exc:
            return _map_gateway_exception(request, exc)

    @api_permission(PERM_GATEWAY_MANAGE)
    def patch(self, request: Request, policy_id: str) -> Response:
        """经 Guard 与乐观版本校验后更新策略。"""
        try:
            actor_id = _actor_user_id(request)
            body = dict(_extract_body_mapping(request))
            dto = parse_policy_patch(body)
            existing = get_visible_policy(policy_id)
            effective_allow_public = (
                bool(existing["allow_public"])
                if dto.allow_public is None
                else dto.allow_public
            )
            receipt_token = str(request.META.get("HTTP_X_GUARD_RECEIPT") or "").strip() or None
            approval_ref = consume_gateway_guard_receipt(
                user_id=actor_id,
                kind_id=GATEWAY_POLICY_WRITE_KIND_ID,
                guard_payload={
                    "operation": "patch",
                    "plugin_id": str(existing["owner_plugin_id"]),
                    "service": str(existing["service"]),
                    "allow_public": effective_allow_public,
                    "policy_id": str(existing["id"]),
                    "mutation": body,
                },
                receipt_token=receipt_token,
            )
            updated = change_policy(actor_id, policy_id, dto, approval_ref=approval_ref)
            return api_success(data=updated, http_status=200, request_id=_request_id(request))
        except Exception as exc:
            return _map_gateway_exception(request, exc)


class RouteListView(APIView):
    """插件网关路由列表查询视图。"""

    @api_permission(PERM_GATEWAY_VIEW)
    def get(self, request: Request) -> Response:
        """分页筛选并排序网关路由列表。"""
        try:
            dto = parse_route_filter(request.query_params.dict())
            data = list_visible_routes(dto)
            return api_success(data=data, request_id=_request_id(request))
        except Exception as exc:
            return _map_gateway_exception(request, exc)


class RouteDetailView(APIView):
    """单条插件网关路由详情视图。"""

    @api_permission(PERM_GATEWAY_VIEW)
    def get(self, request: Request, route_id: str) -> Response:
        """查询单条路由详情及各网关副本同步水位。"""
        try:
            detail = get_visible_route(route_id)
            return api_success(data=detail, request_id=_request_id(request))
        except Exception as exc:
            return _map_gateway_exception(request, exc)


class RevokeView(APIView):
    """管理员强制撤销网关路由视图。"""

    @api_permission(PERM_GATEWAY_REVOKE)
    def post(self, request: Request, route_id: str) -> Response:
        """经 Guard 校验后按期望版本撤销活动路由。"""
        try:
            actor_id = _actor_user_id(request)
            body = dict(_extract_body_mapping(request))
            dto = parse_revoke_request(body)
            receipt_token = str(request.META.get("HTTP_X_GUARD_RECEIPT") or "").strip() or None
            approval_ref = consume_gateway_guard_receipt(
                user_id=actor_id,
                kind_id=GATEWAY_ROUTE_REVOKE_KIND_ID,
                guard_payload={
                    "route_id": str(route_id),
                    "expected_version": dto.expected_version,
                    "mutation": body,
                },
                receipt_token=receipt_token,
            )
            revoked = admin_revoke_route(actor_id, route_id, dto, approval_ref=approval_ref)
            return api_success(data=revoked, http_status=202, request_id=_request_id(request))
        except Exception as exc:
            return _map_gateway_exception(request, exc)


class TicketView(APIView):
    """当前登录用户为受保护网关入口签发一次性兑换票据的视图。"""

    def post(self, request: Request, route_id: str | uuid.UUID | None = None) -> Response:
        """校验登录用户对目标路由资源的权限并签发短期一次性票据（Cache-Control: no-store）。"""
        try:
            actor_id = _actor_user_id(request)
            intent_id = parse_ticket_request(_extract_body_mapping(request))
            target_route_id = str(route_id) if route_id is not None else str(load_navigation_intent(intent_id).get("route_id") or "")
            ticket_data = issue_ticket(
                actor_user_id=actor_id,
                route_id=target_route_id,
                intent_id=intent_id,
            )
            resp = api_success(data=ticket_data, http_status=201, request_id=_request_id(request))
            resp["Cache-Control"] = "no-store, no-cache, must-revalidate, private"
            resp["Pragma"] = "no-cache"
            return resp
        except Exception as exc:
            resp = _map_gateway_exception(request, exc)
            resp["Cache-Control"] = "no-store"
            return resp
