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
    """查询待管理员审批的密码重置请求列表。

    对应接口 ``GET /api/users/password-reset-requests``。

    Args:
        req: 包含可选 ``page`` 和 ``pageSize`` 参数的 HTTP 请求对象。

    Returns:
        包含分页待审批密码重置请求列表的 HTTP 响应对象。
    """
    params = req.validated_query_params or req.query_params
    page = parse_positive_int(params.get("page"), 1)
    page_size = parse_positive_int(params.get("pageSize"), 20, maximum=DEFAULT_MAX_PAGE_SIZE)
    data = list_pending_reset_requests(page=page, page_size=page_size)
    return api_success(data=data)


@api_permission(PERM_MANAGE_USER)
def approvePasswordResetRequest(req: HttpRequest, request_id: str = None) -> HttpResponse:
    """管理员审批通过指定的密码重置请求。

    对应接口 ``POST /api/users/password-reset-requests/<id>/approve``。

    Args:
        req: 发起审批的管理员 HTTP 请求对象。
        request_id: URL 路径中的可选密码重置请求 ID。

    Returns:
        表示审批成功或失败原因的 HTTP 响应对象。
    """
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
    """管理员拒绝指定的密码重置请求。

    对应接口 ``POST /api/users/password-reset-requests/<id>/reject``。

    Args:
        req: 发起拒绝操作的管理员 HTTP 请求对象。
        request_id: URL 路径中的可选密码重置请求 ID。

    Returns:
        表示拒绝成功或失败原因的 HTTP 响应对象。
    """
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
