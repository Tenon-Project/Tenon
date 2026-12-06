"""个性化设置的请求适配。"""
from __future__ import annotations

from collections.abc import Callable

from rest_framework.request import Request
from rest_framework.response import Response

from src.apps.agent.api.common import current_user
from src.apps.agent.services import user_preferences as service
from src.util.i18n_tools import I18nText
from src.util.response_serializers import api_error,api_fail,api_success


def _respond(action:Callable[[],object])->Response:
    """将服务结果和可预期错误映射为统一响应。"""
    try: return api_success(action())
    except PermissionError: return api_fail(I18nText(key="agent.settings.errorPermission",fallback="没有修改此配置的权限"),code="FORBIDDEN",http_status=403)
    except ValueError as error:
        return api_error(I18nText(key="agent.settings.errorInvalid",fallback=str(error)),code="INVALID_REQUEST",http_status=400)


def preferences(request:Request)->Response:
    """读取或全量保存当前用户的个性化设置。"""
    user=current_user(request)
    return _respond(lambda:service.preference_payload(service.get_for_user(user)) if request.method=="GET" else service.update_for_user(user,request.validated_data))
