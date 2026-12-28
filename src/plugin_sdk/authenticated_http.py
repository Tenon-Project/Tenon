"""面向沙箱插件的公开认证 HTTP 请求契约。"""
from __future__ import annotations

import re
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Protocol
from urllib.parse import urlsplit


_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]{1,160}$")
_AUTH_SCHEME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9._~-]{0,31}$")
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+.^_`|~0-9A-Za-z-]+$")
_ALLOWED_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE"})


def _required_name(value: object, field_name: str) -> str:
    """校验并归一化必填标识符名称，非法时抛出 ``ValueError``。"""
    normalized = str(value or "").strip()
    if not _NAME_RE.fullmatch(normalized):
        raise ValueError(f"{field_name} 格式非法")
    return normalized


def _safe_url(value: object) -> str:
    """校验 URL 为无内嵌凭据、无片段的 HTTP/HTTPS 地址。"""
    normalized = str(value or "").strip()
    parsed = urlsplit(normalized)
    if (
        parsed.scheme not in {"http", "https"}
        or not parsed.hostname
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment
    ):
        raise ValueError("url 必须是无内嵌凭据的 HTTP/HTTPS 地址")
    return normalized


@dataclass(slots=True)
class AuthenticatedHttpRequest:
    """插件发往宿主的认证 HTTP 请求；构造期完成全部字段校验。"""

    plugin_id: str
    egress: str
    method: str
    url: str
    secret_ref: str
    authorization_scheme: str
    headers: tuple[tuple[str, str], ...] = ()
    params: tuple[tuple[str, str], ...] = ()
    json_body: Mapping[str, object] | None = None

    def __post_init__(self) -> None:
        """构造期校验方法、URL、Secret 引用、请求头与查询参数。"""
        self.plugin_id = _required_name(self.plugin_id, "plugin_id")
        self.egress = _required_name(self.egress, "egress")
        method = str(self.method or "").strip().upper()
        if method not in _ALLOWED_METHODS:
            raise ValueError("method 不在允许范围")
        self.method = method
        self.url = _safe_url(self.url)
        secret_ref = str(self.secret_ref or "").strip()
        # 空 secret_ref 表示匿名请求：公开数据集清单等场景不需要任何凭据，
        # 此时宿主不注入 Authorization；非空则必须是插件 Secret 引用。
        if secret_ref and not secret_ref.startswith("plugin-secret://"):
            raise ValueError("secret_ref 格式非法")
        self.secret_ref = secret_ref
        scheme = str(self.authorization_scheme or "").strip()
        if secret_ref and not _AUTH_SCHEME_RE.fullmatch(scheme):
            raise ValueError("authorization_scheme 格式非法")
        self.authorization_scheme = scheme
        normalized_headers: list[tuple[str, str]] = []
        for raw_name, raw_value in tuple(self.headers or ()):
            name = str(raw_name or "").strip()
            value = str(raw_value or "")
            if (
                not _HEADER_NAME_RE.fullmatch(name)
                or name.casefold() in {"authorization", "cookie", "proxy-authorization"}
                or "\r" in value
                or "\n" in value
            ):
                raise ValueError("headers 包含不允许的认证或换行内容")
            normalized_headers.append((name, value))
        self.headers = tuple(normalized_headers)
        raw_params = tuple(self.params or ())
        if len(raw_params) > 64:
            raise ValueError("params 数量超过限制")
        normalized_params: list[tuple[str, str]] = []
        for raw_name, raw_value in raw_params:
            name = str(raw_name or "").strip()
            value = str(raw_value or "")
            if (
                not name
                or len(name) > 160
                or len(value) > 2000
                or "\r" in name
                or "\n" in name
                or "\r" in value
                or "\n" in value
            ):
                raise ValueError("params 包含非法名称、换行或超长值")
            normalized_params.append((name, value))
        self.params = tuple(normalized_params)
        if self.json_body is not None and not isinstance(self.json_body, Mapping):
            raise ValueError("json_body 必须是对象")


class AuthenticatedHttpPort(Protocol):
    """宿主实现的认证 HTTP 出站端口。"""

    def request(self, request: AuthenticatedHttpRequest):
        """发起一次由宿主注入凭据的认证 HTTP 请求。

        Args:
            request: 已通过构造期校验的认证 HTTP 请求契约。
        """
        ...


__all__ = ["AuthenticatedHttpPort", "AuthenticatedHttpRequest"]
