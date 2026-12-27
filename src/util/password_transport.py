"""密码请求体传输契约。

浏览器端在非本机开发入口必须使用 ML-KEM-1024 + AES-256-GCM (pqc1) 密文。这里集中处理
解密及受限的兼容明文，避免每个用户管理端点各自遗漏传输边界。
"""
from __future__ import annotations

import ipaddress
from typing import Mapping, Any

from django.conf import settings
from django.http import HttpRequest

from src.apps.core.crypto.password_kem import decrypt_password_envelope


class PasswordTransportError(ValueError):
    """密码传输格式不合法或不满足安全边界。"""


def _is_local_development_request(request: HttpRequest) -> bool:
    """判断请求是否来自 ``DEBUG`` 环境中真实的本机回环地址。

    Args:
        request: 入站 Django HTTP 请求对象。

    Returns:
        允许本地明文兼容时返回 ``True``，否则返回 ``False``。
    """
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
    """读取一个密码字段并执行后量子密文解密或受限本地明文兼容处理。

    同时携带明文与密文属于歧义输入，直接拒绝，避免调用方或日志意外使用
    未保护的值。

    Args:
        request: 入站 Django HTTP 请求对象。
        payload: 请求体字典映射。
        plaintext_field: 明文密码字段名。
        encrypted_field: 加密密码信封字段名。

    Returns:
        解密或验证通过后的明文密码；两个字段均为空时返回 ``""``。

    Raises:
        PasswordTransportError: 同时提供明密文、解密失败或非本地环境传递明文时抛出。
    """
    plaintext = str(payload.get(plaintext_field) or "")
    encrypted = str(payload.get(encrypted_field) or "")
    if plaintext and encrypted:
        raise PasswordTransportError("ambiguous_password_transport")
    if encrypted:
        try:
            return decrypt_password_envelope(encrypted)
        except Exception as exc:
            raise PasswordTransportError("password_decrypt_failed") from exc
    if plaintext:
        if _is_local_development_request(request):
            return plaintext
        raise PasswordTransportError("plaintext_password_not_allowed")
    return ""
