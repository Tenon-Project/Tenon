"""插件 API 端点共用的失败响应构造助手。"""

from src.util.messages import (
    MSG_JSON_PARSE_FAILED,
    MSG_PERMISSION_DENIED,
    MSG_PLUGIN_OPERATION_FAILED,
    MSG_PLUGIN_OVERLOADED,
    MSG_PLUGIN_REQUIRED_PARAM_MISSING,
)
from src.util.response_serializers import api_error, api_fail, i18n_text


def json_parse_failed():
    """返回 JSON 解析失败的统一错误响应。"""
    return api_error(message=i18n_text(MSG_JSON_PARSE_FAILED, fallback="JSON解析失败"))


def required_param_missing(param: str = "参数"):
    """返回必填参数缺失的统一错误响应。

    Args:
        param: 缺失参数的展示名称。
    """
    return api_fail(
        message=i18n_text(
            MSG_PLUGIN_REQUIRED_PARAM_MISSING,
            fallback=f"缺少 {param}",
            param=param,
        )
    )


def permission_denied(detail: str = "Permission denied"):
    """返回权限不足的 403 错误响应。

    Args:
        detail: 权限拒绝的补充说明。
    """
    return api_fail(
        message=i18n_text(MSG_PERMISSION_DENIED, fallback=detail, detail=detail),
        code="PERMISSION_DENIED",
        http_status=403,
    )


def runtime_error(exc: Exception):
    """把运行时异常转换为插件操作失败的统一错误响应。

    Args:
        exc: 捕获到的异常对象。
    """
    detail = str(exc)
    return api_fail(
        message=i18n_text(MSG_PLUGIN_OPERATION_FAILED, fallback=detail, detail=detail)
    )


def operation_error(plugin_id: str, operation: str, exc: Exception, status: int = 500, **extra):
    """构造携带插件、操作与异常结构化信息的失败响应。

    Args:
        plugin_id: 出错的插件 ID。
        operation: 出错的操作名。
        exc: 捕获到的异常对象。
        status: HTTP 状态码，默认 500。
        **extra: 追加到错误详情的附加字段。
    """
    error_type = type(exc).__name__
    message = str(exc)
    detail = {
        "plugin_id": plugin_id,
        "operation": operation,
        "error_type": error_type,
        "message": message,
    }
    detail.update(extra)
    return api_fail(
        message=i18n_text(
            MSG_PLUGIN_OPERATION_FAILED,
            fallback=f"{operation}: {error_type}: {message}",
            operation=operation,
            detail=message,
        ),
        http_status=status,
        data={"error": detail},
    )


def plugin_overloaded(
    plugin_id: str,
    operation: str,
    exc: Exception,
    *,
    status: int,
    retry_after: int,
    **extra,
):
    """插件侧过载或暂不可用时的降级响应。

    Args:
        plugin_id: 出错的插件 ID。
        operation: 出错的操作名。
        exc: 捕获到的异常对象。
        status: HTTP 状态码（429 或 503）。
        retry_after: 建议客户端重试的等待秒数。
        **extra: 追加到错误详情的附加字段。

    过载不是服务端缺陷，客户端按 ``Retry-After`` 退避重试即可恢复，
    因此返回 429/503 并显式携带重试语义与结构化错误码，而不是笼统的 500。
    """
    code = "PLUGIN_OVERLOADED" if status == 429 else "PLUGIN_TEMPORARILY_UNAVAILABLE"
    detail = {
        "plugin_id": plugin_id,
        "operation": operation,
        "error_type": type(exc).__name__,
        "message": str(exc),
        "retryable": True,
        "retry_after": int(retry_after),
    }
    detail.update(extra)
    response = api_fail(
        message=i18n_text(
            MSG_PLUGIN_OVERLOADED,
            fallback="插件服务繁忙，请稍后重试",
            retry_after=int(retry_after),
        ),
        code=code,
        http_status=status,
        data={"error": detail},
    )
    response["Retry-After"] = str(int(retry_after))
    return response
