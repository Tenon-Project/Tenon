"""容器镜像仓库账户密码的 AES-256-GCM 对称加解密工具。

使用 ``SymmetricCipher(domain="container_registry_password")``（HKDF-SHA384 + AES-256-GCM），
并保留旧版 Fernet 密文的受控只读兼容解密。
"""
from __future__ import annotations

import base64
import hashlib

from django.conf import settings

from src.apps.core.crypto.symmetric import CryptoSymmetricError, SymmetricCipher


def _registry_cipher() -> tuple[SymmetricCipher, bytes]:
    """根据 Django SECRET_KEY 构造容器仓库密码加解密器及旧版 Fernet 密钥。

    Returns:
        由 ``SymmetricCipher`` 实例和兼容旧版 Fernet 的密钥字节串组成的二元组。
    """
    secret_bytes = settings.SECRET_KEY.encode("utf-8")
    key_material = hashlib.sha256(secret_bytes).digest()
    return (
        SymmetricCipher(secret_bytes, domain="container_registry_password"),
        base64.urlsafe_b64encode(key_material),
    )


def encrypt_registry_password(plaintext: str) -> str:
    """加密仓库账户密码，返回 ``enc:v2:`` 密文（UTF-8 字符串）。

    Args:
        plaintext: 明文密码字符串。

    Returns:
        加密后的密文字符串；空输入返回空字符串。
    """
    if not plaintext:
        return ""
    cipher, _ = _registry_cipher()
    return cipher.encrypt(plaintext.encode("utf-8"))


def decrypt_registry_password(ciphertext: str) -> str:
    """解密仓库账户密码，返回明文；兼容旧版 Fernet 密文。

    Args:
        ciphertext: 待解密的密文字符串。

    Returns:
        解密后的明文密码；空输入返回空字符串。

    Raises:
        ValueError: 密文无法解密时抛出。
    """
    if not ciphertext:
        return ""
    cipher, legacy_key = _registry_cipher()
    try:
        return cipher.decrypt(ciphertext, legacy_fernet_key=legacy_key).decode("utf-8")
    except CryptoSymmetricError as exc:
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
