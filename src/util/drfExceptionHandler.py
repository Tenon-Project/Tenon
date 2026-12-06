from rest_framework.exceptions import ErrorDetail, ParseError, ValidationError
from rest_framework.views import exception_handler as drf_exception_handler

from src.util.logger import Log
from src.util.response_serializers import api_error, api_fail, i18n_text
from src.util.messages import MSG_JSON_PARSE_FAILED, MSG_PARAMS_INCOMPLETE, MSG_SERVER_ERROR, MSG_S3_UNAVAILABLE


def exception_handler(exc, context):
    # S3 存储不可用（本地降级模式下的 STS 等能力）：统一以 503 +
    # S3_UNAVAILABLE 错误码呈现，避免裸 500 泄露内部细节、误导客户端重试。
    try:
        from src.util.s3Utils import S3StorageUnavailable

        if isinstance(exc, S3StorageUnavailable):
            return api_fail(
                message=i18n_text(MSG_S3_UNAVAILABLE, fallback="当前运行于本地存储模式，该 S3 存储能力不可用，请配置 S3 存储端点"),
                code="S3_UNAVAILABLE",
                http_status=503,
            )
    except Exception:  # 兜底路径自身异常不应阻断原有处理
        pass

    response = drf_exception_handler(exc, context)

    if response is None:
        request = context.get("request") if isinstance(context, dict) else None
        if request is not None:
            path = request.path
            method = request.method
            request_id = request.request_id
            Log.opt(exception=exc).error(
                f"Unhandled API exception: {method} {path} request_id={request_id}"
            )
        else:
            Log.opt(exception=exc).error("Unhandled API exception")
        return api_error(
            message=i18n_text(MSG_SERVER_ERROR, fallback="服务器内部错误"),
            http_status=500,
        )

    data = response.data
    status_code = response.status_code

    code = None

    if isinstance(data, dict):
        if "detail" in data:
            msg = data["detail"]
            code = msg.code if isinstance(msg, ErrorDetail) else None
        else:
            field = list(data.keys())[0]
            errors = data[field]
            if isinstance(errors, list):
                first_error = errors[0]
                msg = str(first_error)
                code = first_error.code if isinstance(first_error, ErrorDetail) else None
            else:
                msg = str(errors)
                code = errors.code if isinstance(errors, ErrorDetail) else None
    elif isinstance(data, list):
        first_error = data[0]
        msg = str(first_error)
        code = first_error.code if isinstance(first_error, ErrorDetail) else None
    else:
        msg = str(data)

    if isinstance(exc, ParseError):
        return api_error(
            message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"),
            http_status=status_code,
        )
    elif isinstance(exc, ValidationError) and not (isinstance(code, str) and code.isupper()):
        return api_error(
            message=i18n_text(MSG_PARAMS_INCOMPLETE, fallback="参数不完整"),
            http_status=status_code,
        )
    else:
        kwargs = {"http_status": status_code}
        if isinstance(code, str) and code.isupper():
            kwargs["code"] = code
        return api_fail(message=str(msg), **kwargs)
