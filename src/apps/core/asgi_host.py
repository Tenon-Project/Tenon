"""在 Django 之前处理原始 ASGI 请求时复用的 Host/协议辅助函数。"""
from __future__ import annotations

import fnmatch

from django.conf import settings


def header_value(scope: dict, name: str) -> str:
    """读取 ASGI scope 中的首个同名请求头（小写 name）。"""
    target = name.lower().encode("latin-1")
    for key, value in scope.get("headers") or ():
        if key.lower() == target:
            return value.decode("latin-1", errors="ignore").strip()
    return ""


def request_host(scope: dict) -> str:
    """从 Host 头提取不带端口的主机名（兼容 IPv6 与端口）。"""
    host = header_value(scope, "host")
    if "@" in host:
        host = host.rsplit("@", 1)[-1]
    if host.startswith("["):
        return host.split("]", 1)[0] + "]"
    if host.rsplit(":", 1)[-1].isdigit():
        return host.rsplit(":", 1)[0]
    return host.rsplit(",", 1)[0]


def request_scheme(scope: dict) -> str:
    """返回请求 scheme，优先信任反代设置的 X-Forwarded-Proto。"""
    forwarded = header_value(scope, "x-forwarded-proto").split(",")[0].strip().lower()
    if forwarded in {"http", "https"}:
        return forwarded
    return str(scope.get("scheme") or "http")


def host_allowed(host: str) -> bool:
    """按 ``settings.ALLOWED_HOSTS`` 校验 Host；DEBUG 下放行全部。"""
    if bool(settings.DEBUG):
        return True
    normalized = (host or "").lower().strip(".")
    if not normalized:
        return False
    allowed = [str(item).lower() for item in (getattr(settings, "ALLOWED_HOSTS", []) or [])]
    if "*" in allowed:
        return True
    if not allowed:
        return False
    for pattern in allowed:
        pattern = str(pattern).lower()
        if pattern.startswith("."):
            base = pattern.lstrip(".")
            if normalized == base or normalized.endswith("." + base):
                return True
        elif fnmatch.fnmatchcase(normalized, pattern) or normalized == pattern:
            return True
    return False


__all__ = ["header_value", "host_allowed", "request_host", "request_scheme"]
