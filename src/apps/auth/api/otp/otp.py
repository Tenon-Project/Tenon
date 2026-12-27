from django.http import HttpRequest, HttpResponse

from src.apps.user_manager.util.userUtils import get_user_by_id
from src.apps.auth.utils.otpUtils import verify_2fa

from src.util.requestUtils import get_user_id_from_request
from src.util.response_serializers import api_success, api_fail, api_error, i18n_text
from src.util.messages import MSG_OTP_VERIFY_FAILED, MSG_PARAMS_INCOMPLETE, MSG_REQUEST_METHOD_INVALID


def check_otp_input(request: HttpRequest) -> HttpResponse:
    """检查用户通过 GET 查询参数提交的二次验证凭证。

    Args:
        request: 包含 ``code`` 查询参数的 HTTP 请求对象。

    Returns:
        校验通过返回成功响应；方法非法、参数缺失或验证失败返回错误响应。
    """
    uid = get_user_id_from_request(request)
    user = get_user_by_id(uid)
    if not request.method == 'GET':
        return api_error(
            message=i18n_text(MSG_REQUEST_METHOD_INVALID, fallback="请求方法不正确"),
            http_status=405,
        )
    otp_code = request.query_params.get("code", None)
    if not otp_code:
        return api_error(message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"))
    if verify_2fa(user, otp_code, request=request):
        return api_success()
    return api_fail(message=i18n_text(MSG_OTP_VERIFY_FAILED, fallback="验证失败，请检查您的验证码是否正确"))
