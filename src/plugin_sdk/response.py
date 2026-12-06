"""API response helpers for Tenon plugins."""

from __future__ import annotations

from dataclasses import dataclass
from collections.abc import Mapping
from typing import Any

from src.plugin_sdk.runtime import get_context


@dataclass(frozen=True)
class I18nText:
    key: str
    params: dict[str, Any] | None = None
    fallback: str | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {"key": self.key}
        if self.params:
            payload["params"] = self.params
        if self.fallback:
            payload["fallback"] = self.fallback
        return payload

    def __str__(self) -> str:
        return self.fallback or self.key


def i18n_text(key: str, fallback: str | None = None, **params: Any) -> I18nText:
    return I18nText(key=key, params=params or None, fallback=fallback)


def _context_http():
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
    """Build a bodyless framework response with CR/LF-safe headers."""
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
    """Return a 303 with a short-lived Secure/HttpOnly host-only cookie."""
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
    return api_success(data=data, message=msg, http_status=http_code, **kwargs)


def error(msg: str = "error", http_code: int = 200, **kwargs):
    return api_fail(message=msg, http_status=http_code, **kwargs)


def file_response(filename: str, **kwargs):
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
