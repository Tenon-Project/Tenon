from __future__ import annotations

from django.http import HttpRequest, HttpResponse

from src.apps.user_manager.util import userUtils
from src.util.messages import MSG_NOT_LOGGED_IN
from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_error, api_fail, i18n_text


def resolve_current_user(req: HttpRequest) -> tuple[object | None, HttpResponse | None]:
    """解析用户管理接口当前已认证的用户对象。

    Args:
        req: 携带已认证用户上下文的 HTTP 请求对象。

    Returns:
        成功时返回 ``(user, None)``；请求应终止时返回 ``(None, response)``。
    """
    user_id = get_user_id_from_request(req)
    if not user_id:
        return None, api_error(
            message=i18n_text(MSG_NOT_LOGGED_IN, fallback="账户未登录"),
            http_status=403,
        )

    user = userUtils.get_user_by_id(user_id)
    if not user:
        return None, api_fail(
            message=i18n_text(MSG_NOT_LOGGED_IN, fallback="登录状态已失效，请重新登录"),
            code="NOT_AUTHENTICATED",
            http_status=403,
        )

    return user, None
