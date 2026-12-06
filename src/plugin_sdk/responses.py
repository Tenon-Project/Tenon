"""统一响应快捷方法 — 与 response.py 保持兼容的增强版。

所有函数均委托给 ``response.py`` 中的 ``api_success`` / ``api_fail`` / ``api_error``，
保持响应格式一致（``status: 1/0/-1``），同时提供更便捷的函数名和额外辅助方法。

用法:
    from src.plugin_sdk.responses import ok, fail, error, paginated, file_stream
"""

from __future__ import annotations

import math
from typing import Any, Iterable

from src.plugin_sdk.response import api_success, api_fail, api_error, file_response


def ok(data: Any = None, message: str = "success", **extra) -> Any:
    """成功响应 — ``status=1``，HTTP 200。

    Args:
        data: 响应数据（任意 JSON 可序列化对象）。
        message: 响应消息，默认 ``"success"``。
        **extra: 透传给 ``api_success`` 的额外字段。

    Returns:
        标准成功响应对象。
    """
    return api_success(data=data, message=message, http_status=200, **extra)


def fail(message: str = "操作失败", code: str | None = None, data: Any = None, **extra) -> Any:
    """业务失败响应 — ``status=0``，HTTP 200。

    Args:
        message: 失败原因描述。
        code: 业务错误码（可选）。
        data: 附加数据（可选）。
        **extra: 透传给 ``api_fail`` 的额外字段。

    Returns:
        标准失败响应对象。
    """
    kwargs: dict[str, Any] = {"message": message, "http_status": 200}
    if code is not None:
        kwargs["code"] = code
    if data is not None:
        kwargs["data"] = data
    kwargs.update(extra)
    return api_fail(**kwargs)


def error(message: str = "服务器错误", status_code: int = 500, code: str | None = None, **extra) -> Any:
    """错误响应 — ``status=-1``，默认 HTTP 500。

    Args:
        message: 错误描述。
        status_code: HTTP 状态码，默认 500。
        code: 业务错误码（可选）。
        **extra: 透传给 ``api_error`` 的额外字段。

    Returns:
        标准错误响应对象。
    """
    kwargs: dict[str, Any] = {"message": message, "http_status": status_code}
    if code is not None:
        kwargs["code"] = code
    kwargs.update(extra)
    return api_error(**kwargs)


def paginated(
    items: Iterable[Any],
    total: int,
    page: int,
    size: int,
    *,
    message: str = "success",
) -> Any:
    """分页响应 — 自动计算分页元数据并返回 ``status=1`` 响应。

    Args:
        items: 当前页数据列表。
        total: 总记录数。
        page: 当前页码（从 1 开始）。
        size: 每页条数。
        message: 响应消息。

    Returns:
        包含分页元数据的成功响应对象。
    """
    total = max(0, int(total))
    page = max(1, int(page))
    size = max(1, int(size))
    max_page = math.ceil(total / size) if size > 0 else 0

    data = {
        "list": list(items),
        "pagination": {
            "total": total,
            "page": page,
            "size": size,
            "maxPage": max_page,
            "currentPage": page,
        },
    }
    return api_success(data=data, message=message, http_status=200)


def file_stream(
    path_or_stream: Any,
    filename: str,
    content_type: str | None = None,
) -> Any:
    """文件流响应 — 通过 SDK gateway 返回文件下载响应。

    优先使用 SDK 的 ``file_response`` gateway 能力。当 gateway 不可用时
    （例如在纯单元测试环境中），回退到构建 Django ``StreamingHttpResponse``。

    Args:
        path_or_stream: 文件路径（``str``）或可迭代流对象。
        filename: 下载文件名（用于 ``Content-Disposition``）。
        content_type: MIME 类型，默认 ``"application/octet-stream"``。

    Returns:
        文件流响应对象。
    """
    content_type = content_type or "application/octet-stream"

    # 如果 path_or_stream 是字符串路径，优先走 gateway file_response
    if isinstance(path_or_stream, str):
        try:
            return file_response(
                filename=filename,
                path=path_or_stream,
                content_type=content_type,
            )
        except RuntimeError:
            pass
        # Fallback: 直接构建 StreamingHttpResponse
        from urllib.parse import quote
        from django.http import StreamingHttpResponse
        from src.util import file_util

        if not file_util.is_file(path_or_stream):
            return api_fail(message="文件不存在", http_status=200)

        safe_name = quote(filename)
        response = StreamingHttpResponse(content_type=content_type)
        response["Content-Disposition"] = f'attachment; filename="{safe_name}"'
        response["Access-Control-Expose-Headers"] = "Content-Disposition"
        response.streaming_content = file_util.file_iterator(path_or_stream)
        return response

    # path_or_stream 是可迭代流对象
    from urllib.parse import quote
    from django.http import StreamingHttpResponse

    safe_name = quote(filename)
    response = StreamingHttpResponse(content_type=content_type)
    response["Content-Disposition"] = f'attachment; filename="{safe_name}"'
    response["Access-Control-Expose-Headers"] = "Content-Disposition"
    response.streaming_content = path_or_stream
    return response


__all__ = [
    "error",
    "fail",
    "file_stream",
    "ok",
    "paginated",
]
