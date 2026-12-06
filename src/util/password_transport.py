"""密码请求体传输契约。

浏览器端在非本机开发入口必须使用 RSA-OAEP 密文。这里集中处理解密及
受限的兼容明文，避免每个用户管理端点各自遗漏传输边界。
"""
from __future__ import annotations

import ipaddress
from typing import Mapping, Any

from django.conf import settings
from django.http import HttpRequest

from src.util.rsaUtils import decrypt_password


class PasswordTransportError(ValueError):
    """密码传输格式不合法或不满足安全边界。"""


def _is_local_development_request(request: HttpRequest) -> bool:
    """仅接受 DEBUG 环境中来自真实回环对端的旧明文字段。"""
    if not settings.DEBUG:
        return False
    remote_addr = str(request.META.get("REMOTE_ADDR") or "").strip()
    try:
        return ipaddress.ip_address(remote_addr).is_loopback
    except ValueError:
        return False


def read_transport_password(
    request: HttpRequest,
    payload: Mapping[str, Any],
    *,
    plaintext_field: str,
    encrypted_field: str,
) -> str:
    """读取一个密码字段并执行 RSA 解密或严格受限的本地兼容处理。

    同时携带明文与密文属于歧义输入，直接拒绝，避免调用方或日志意外使用
    未保护的值。
    """
    plaintext = str(payload.get(plaintext_field) or "")
    encrypted = str(payload.get(encrypted_field) or "")
    if plaintext and encrypted:
        raise PasswordTransportError("ambiguous_password_transport")
    if encrypted:
        try:
            return decrypt_password(encrypted)
        except Exception as exc:
            raise PasswordTransportError("password_decrypt_failed") from exc
    if plaintext:
        if _is_local_development_request(request):
            return plaintext
        raise PasswordTransportError("plaintext_password_not_allowed")
    return ""
