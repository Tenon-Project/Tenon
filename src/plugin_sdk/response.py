"""Tenon 插件 API 响应辅助工具。"""

from __future__ import annotations

from dataclasses import dataclass
from collections.abc import Mapping
from typing import Any

from src.plugin_sdk.runtime import get_context


@dataclass(frozen=True)
class I18nText:
    """国际化文本占位符：由前端按 ``key`` 与参数渲染文案。"""

    key: str
    params: dict[str, Any] | None = None
    fallback: str | None = None

    def to_dict(self) -> dict[str, Any]:
        """转换为响应序列化字典，仅携带非空字段。

        Returns:
            至少含 ``key`` 的字典，按需附加 ``params`` / ``fallback``。
        """
        payload: dict[str, Any] = {"key": self.key}
        if self.params:
            payload["params"] = self.params
        if self.fallback:
            payload["fallback"] = self.fallback
        return payload

    def __str__(self) -> str:
        """返回兜底文案，缺省时返回 ``key``。"""
        return self.fallback or self.key


def i18n_text(key: str, fallback: str | None = None, **params: Any) -> I18nText:
    """构造国际化文本占位符。

    Args:
        key: 文案键。
        fallback: 兜底文案（前端无对应词条时使用）。
        **params: 文案渲染参数。

    Returns:
        ``I18nText`` 实例。
    """
    return I18nText(key=key, params=params or None, fallback=fallback)


def _context_http():
    """读取当前调用上下文的 HTTP 能力，上下文不可用时返回 None。"""
    try:
        return get_context().http
    except RuntimeError:
        return None


def api_success(
    data: Any = None,
    *,
    message: I18nText | str | dict | None = None,
    msg_key: str | None = None,
    msg_params: dict | None = None,
    http_status: int = 200,
    **extra,
):
    """构造成功响应（``status=1``）。

    优先走当前调用上下文的 HTTP 能力；上下文不可用时
    回退到宿主统一响应序列化器。

    Args:
        data: 响应数据。
        message: 响应消息（``I18nText`` / 字符串 / dict）。
        msg_key: 消息文案键；提供且 ``message`` 为空时自动构造 ``I18nText``。
        msg_params: 消息文案渲染参数。
        http_status: HTTP 状态码。
        **extra: 附加到响应体的字段。

    Returns:
        标准成功响应对象。
    """
    if msg_key and message is None:
        message = I18nText(key=msg_key, params=msg_params)
    http = _context_http()
    if http is not None and callable(http.success):
        return http.success(data=data, message=message, http_status=http_status, **extra)
    from src.apps.plugin.core.sandbox import trusted_internal_imports
    with trusted_internal_imports():
        from src.util.response_serializers import api_success as host_api_success
        return host_api_success(data=data, message=message, http_status=http_status, **extra)


def api_fail(
    message: I18nText | str | dict | None = None,
    *,
    msg_key: str | None = None,
    msg_params: dict | None = None,
    code: str | None = None,
    http_status: int = 200,
    **extra,
):
    """构造业务失败响应（``status=0``）。

    优先走当前调用上下文的 HTTP 能力；上下文不可用时
    回退到宿主统一响应序列化器。

    Args:
        message: 失败原因消息（``I18nText`` / 字符串 / dict）。
        msg_key: 消息文案键；提供且 ``message`` 为空时自动构造 ``I18nText``。
        msg_params: 消息文案渲染参数。
        code: 业务错误码。
        http_status: HTTP 状态码。
        **extra: 附加到响应体的字段。

    Returns:
        标准失败响应对象。
    """
    if msg_key and message is None:
        message = I18nText(key=msg_key, params=msg_params)
    http = _context_http()
    if http is not None and callable(http.fail):
        return http.fail(message=message, code=code, http_status=http_status, **extra)
    from src.apps.plugin.core.sandbox import trusted_internal_imports
    with trusted_internal_imports():
        from src.util.response_serializers import api_fail as host_api_fail
        return host_api_fail(message=message, code=code, http_status=http_status, **extra)


def api_error(
    message: I18nText | str | dict | None = None,
    *,
    msg_key: str | None = None,
    msg_params: dict | None = None,
    code: str | None = None,
    http_status: int = 400,
    **extra,
):
    """构造错误响应（``status=-1``），默认 HTTP 400。

    优先走当前调用上下文的 HTTP 能力；上下文不可用时
    回退到宿主统一响应序列化器。

    Args:
        message: 错误消息（``I18nText`` / 字符串 / dict）。
        msg_key: 消息文案键；提供且 ``message`` 为空时自动构造 ``I18nText``。
        msg_params: 消息文案渲染参数。
        code: 业务错误码。
        http_status: HTTP 状态码。
        **extra: 附加到响应体的字段。

    Returns:
        标准错误响应对象。
    """
    if msg_key and message is None:
        message = I18nText(key=msg_key, params=msg_params)
    http = _context_http()
    if http is not None and callable(http.error):
        return http.error(message=message, code=code, http_status=http_status, **extra)
    from src.apps.plugin.core.sandbox import trusted_internal_imports
    with trusted_internal_imports():
        from src.util.response_serializers import api_error as host_api_error
        return host_api_error(message=message, code=code, http_status=http_status, **extra)


def empty_response(*, status: int = 204, headers: Mapping[str, object] | None = None):
    """构造无响应体的框架响应，响应头经过 CR/LF 安全校验。

    Args:
        status: HTTP 状态码，必须在 100..599 之间。
        headers: 响应头映射；名称不得含 CR/LF/冒号，值不得含 CR/LF。

    Returns:
        Django ``HttpResponse`` 实例。

    Raises:
        ValueError: 状态码越界或响应头非法时抛出。
    """
    if isinstance(status, bool) or not 100 <= int(status) <= 599:
        raise ValueError("status must be between 100 and 599")
    normalized_headers: dict[str, str] = {}
    for key, value in dict(headers or {}).items():
        name = str(key or "").strip()
        text = str(value or "")
        if not name or any(char in name for char in "\r\n:"):
            raise ValueError("response header name is invalid")
        if "\r" in text or "\n" in text:
            raise ValueError("response header value is invalid")
        normalized_headers[name] = text
    from src.apps.plugin.core.sandbox import trusted_internal_imports
    with trusted_internal_imports():
        from django.http import HttpResponse
        return HttpResponse(status=int(status), headers=normalized_headers)


def redirect_with_host_cookie(
    *,
    location: str,
    cookie_name: str,
    cookie_value: str,
    max_age: int,
):
    """返回携带短期 Secure/HttpOnly Host-only Cookie 的 303 重定向。

    Args:
        location: 重定向目标，必须是站内绝对路径（以 ``/`` 开头且非 ``//``）。
        cookie_name: Cookie 名，必须以 ``__Host-`` 前缀开头。
        cookie_value: Cookie 值，非空且不超过 512 字符。
        max_age: Cookie 有效期（秒），1..86400。

    Returns:
        带 ``Location`` 头与 ``Set-Cookie`` 的 303 响应。

    Raises:
        ValueError: 重定向地址、Cookie 名/值或有效期非法时抛出。
    """
    location = str(location or "")
    if not location.startswith("/") or location.startswith("//") or "\r" in location or "\n" in location:
        raise ValueError("redirect location must be a local absolute path")
    cookie_name = str(cookie_name or "")
    cookie_value = str(cookie_value or "")
    if not cookie_name.startswith("__Host-") or not cookie_value or len(cookie_value) > 512:
        raise ValueError("host cookie is invalid")
    if isinstance(max_age, bool) or not 1 <= int(max_age) <= 86400:
        raise ValueError("host cookie max_age is invalid")
    from src.apps.plugin.core.sandbox import trusted_internal_imports
    with trusted_internal_imports():
        from django.http import HttpResponse
        response = HttpResponse(status=303, headers={"Location": location})
        response.set_cookie(
            cookie_name,
            cookie_value,
            max_age=int(max_age),
            path="/",
            secure=True,
            httponly=True,
            samesite="Lax",
        )
        return response


def success(data: Any = "", msg: str = "success", http_code: int = 200, **kwargs):
    """``api_success`` 的简化别名，按位置参数传参与。"""
    return api_success(data=data, message=msg, http_status=http_code, **kwargs)


def error(msg: str = "error", http_code: int = 200, **kwargs):
    """``api_fail`` 的简化别名，按位置参数传参与。"""
    return api_fail(message=msg, http_status=http_code, **kwargs)


def file_response(filename: str, **kwargs):
    """通过当前调用上下文签发文件下载响应。

    Args:
        filename: 下载文件名。
        **kwargs: 透传给上下文 HTTP 能力的文件响应参数。

    Returns:
        文件响应对象。

    Raises:
        RuntimeError: 在宿主调用上下文之外（SDK 上下文不可用）时抛出。
    """
    http = _context_http()
    if http is not None and callable(http.file_response):
        return http.file_response(filename, **kwargs)
    raise RuntimeError("plugin SDK context is unavailable outside a host invocation")


__all__ = [
    "I18nText",
    "api_error",
    "api_fail",
    "api_success",
    "error",
    "empty_response",
    "file_response",
    "i18n_text",
    "redirect_with_host_cookie",
    "success",
]
