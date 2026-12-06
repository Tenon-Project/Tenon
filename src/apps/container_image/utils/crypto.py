"""容器镜像仓库账户密码的 Fernet 对称加解密工具。

复用项目已有的 Fernet 加密模式（与 credential_store.py、config_manager.py 一致），
使用 settings.SECRET_KEY → SHA-256 派生 Fernet 密钥。
"""
from __future__ import annotations

import base64
import hashlib

from cryptography.fernet import Fernet, InvalidToken
from django.conf import settings


def _registry_cipher() -> Fernet:
    """根据 Django SECRET_KEY 派生 Fernet 密钥。"""
    key_material = hashlib.sha256(settings.SECRET_KEY.encode("utf-8")).digest()
    return Fernet(base64.urlsafe_b64encode(key_material))


def encrypt_registry_password(plaintext: str) -> str:
    """加密仓库账户密码，返回 Fernet 密文（UTF-8 字符串）。

    Args:
        plaintext: 明文密码。

    Returns:
        Fernet 加密后的密文字符串；空输入返回空字符串。
    """
    if not plaintext:
        return ""
    return _registry_cipher().encrypt(plaintext.encode("utf-8")).decode("utf-8")


def decrypt_registry_password(ciphertext: str) -> str:
    """解密仓库账户密码，返回明文。

    Args:
        ciphertext: Fernet 密文字符串。

    Returns:
        解密后的明文密码；空输入返回空字符串。

    Raises:
        ValueError: 密文无法解密（密钥不匹配或密文损坏）。
    """
    if not ciphertext:
        return ""
    try:
        return _registry_cipher().decrypt(ciphertext.encode("utf-8")).decode("utf-8")
    except InvalidToken as exc:
        raise ValueError("仓库账户密码密文无法解密") from exc


def mask_registry_password(ciphertext: str) -> str:
    """对已加密的密码进行脱敏展示。

    Args:
        ciphertext: Fernet 密文字符串。

    Returns:
        脱敏后的展示字符串。
    """
    if not ciphertext:
        return ""
    return "********"
