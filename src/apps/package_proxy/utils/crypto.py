"""pip 中央代理镜像凭证的 AES-256-GCM 加解密工具。

复用 ``core.crypto.symmetric.SymmetricCipher``（HKDF-SHA384 + AES-256-GCM），
域独立于容器仓库密码；凭证只存密文，API 响应只回显 has_credentials。
"""

from __future__ import annotations

import json

from src.apps.core.crypto.symmetric import CryptoSymmetricError, SymmetricCipher

_DOMAIN = "pip_mirror_credential"


def _mirror_cipher() -> SymmetricCipher:
    """依据 Django SECRET_KEY 构造 pip 镜像凭证加解密器。"""
    from django.conf import settings

    return SymmetricCipher(settings.SECRET_KEY.encode("utf-8"), domain=_DOMAIN)


def encrypt_mirror_credentials(username: str, secret: str) -> str:
    """把镜像用户名与凭证明文加密为 ``enc:v2:`` 密文 JSON。

    Args:
        username: 上游索引认证用户名。
        secret: 密码或 token 明文。

    Returns:
        加密后的密文字符串；两者均为空时返回空串（无凭证）。

    Raises:
        ValueError: 加密失败。
    """
    if not username and not secret:
        return ""
    payload = json.dumps({"username": username, "secret": secret}, ensure_ascii=False)
    try:
        return _mirror_cipher().encrypt(payload.encode("utf-8"))
    except CryptoSymmetricError as exc:
        raise ValueError("pip 镜像凭证加密失败") from exc


def decrypt_mirror_credentials(ciphertext: str) -> tuple[str, str]:
    """解密镜像凭证密文。

    Args:
        ciphertext: ``encrypt_mirror_credentials`` 产出的密文。

    Returns:
        (username, secret) 二元组；空密文返回 ("", "")。

    Raises:
        ValueError: 密文损坏或无法解密。
    """
    if not ciphertext:
        return "", ""
    try:
        payload = json.loads(_mirror_cipher().decrypt(ciphertext).decode("utf-8"))
    except (CryptoSymmetricError, json.JSONDecodeError) as exc:
        raise ValueError("pip 镜像凭证密文无法解密") from exc
    if not isinstance(payload, dict):
        raise ValueError("pip 镜像凭证密文载荷结构非法")
    username = payload.get("username", "")
    secret = payload.get("secret", "")
    if not isinstance(username, str) or not isinstance(secret, str):
        raise ValueError("pip 镜像凭证密文载荷字段类型非法")
    return username, secret
