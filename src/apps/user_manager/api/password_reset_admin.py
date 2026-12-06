from django.http import HttpRequest, HttpResponse

from src.apps.auth.services.password_reset import (
    list_pending_reset_requests,
    approve_password_reset_request,
    reject_password_reset_request,
)
from src.apps.permission_manager.util.api_permission import api_permission
from src.util.pageUtils import DEFAULT_MAX_PAGE_SIZE, parse_positive_int
from src.util.permissions import PERM_MANAGE_USER
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_success, api_fail, i18n_text


@api_permission(PERM_MANAGE_USER)
def listPasswordResetRequests(req: HttpRequest) -> HttpResponse:
    """GET /api/users/password-reset-requests — 管理员查询待审批密码重置请求"""
    params = req.validated_query_params or req.query_params
    page = parse_positive_int(params.get("page"), 1)
    page_size = parse_positive_int(params.get("pageSize"), 20, maximum=DEFAULT_MAX_PAGE_SIZE)
    data = list_pending_reset_requests(page=page, page_size=page_size)
    return api_success(data=data)


@api_permission(PERM_MANAGE_USER)
def approvePasswordResetRequest(req: HttpRequest, request_id: str = None) -> HttpResponse:
    """POST /api/users/password-reset-requests/<id>/approve — 管理员审批密码重置请求"""
    rid = request_id
    if not rid:
        rid = req.validated_data.get("id", "")
    if not rid:
        return api_fail(
            message=i18n_text("api.common.paramsIncomplete", fallback="参数不完整"),
            code="MISSING_ID",
        )

    admin_id = get_user_id_from_request(req)
    result = approve_password_reset_request(str(rid), admin_id)

    if result["success"]:
        return api_success(
            message=i18n_text("api.auth.resetApproved", fallback=result["msg"]),
        )
    return api_fail(
        message=i18n_text(
            result.get("code", "api.auth.resetApproveFailed"),
            fallback=result.get("msg", "审批失败"),
        ),
        code=result.get("code"),
    )


@api_permission(PERM_MANAGE_USER)
def rejectPasswordResetRequest(req: HttpRequest, request_id: str = None) -> HttpResponse:
    """POST /api/users/password-reset-requests/<id>/reject — 管理员拒绝密码重置请求"""
    rid = request_id
    if not rid:
        rid = req.validated_data.get("id", "")
    if not rid:
        return api_fail(
            message=i18n_text("api.common.paramsIncomplete", fallback="参数不完整"),
            code="MISSING_ID",
        )

    admin_id = get_user_id_from_request(req)
    result = reject_password_reset_request(str(rid), admin_id)

    if result["success"]:
        return api_success(
            message=i18n_text("api.auth.resetRejected", fallback=result["msg"]),
        )
    return api_fail(
        message=i18n_text(
            result.get("code", "api.auth.resetRejectFailed"),
            fallback=result.get("msg", "拒绝失败"),
        ),
        code=result.get("code"),
    )
