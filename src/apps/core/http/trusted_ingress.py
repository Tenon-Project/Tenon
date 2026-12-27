"""仅反向代理可达的请求元信息的通用校验：受信入口密钥读取与令牌比对。"""

from __future__ import annotations

import hmac
from pathlib import Path


TRUSTED_INGRESS_TOKEN_META_KEY = "HTTP_X_SM_TRUSTED_INGRESS_TOKEN"
TRUSTED_INGRESS_VERIFIED_META_KEY = "HTTP_X_SM_TRUSTED_INGRESS_VERIFIED"
TRUSTED_INGRESS_VERIFIED_VALUE = "1"
TRUSTED_INGRESS_SECRET_FILE_ENVIRONMENT = "TRUSTED_INGRESS_SECRET_FILE"


def read_trusted_ingress_secret(path: str) -> str:
    """读取并校验受信入口密钥文件：常规文件、大小受限、字符集与长度达标。"""
    candidate = Path(path)
    if not candidate.is_file() or candidate.is_symlink():
        raise ValueError("trusted ingress secret file must be a regular file")
    if candidate.stat().st_size > 512:
        raise ValueError("trusted ingress secret file exceeds the hard size limit")
    secret = candidate.read_text(encoding="ascii").strip()
    if (
        len(secret) < 32
        or not secret.isascii()
        or any(character not in "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_-" for character in secret)
    ):
        raise ValueError("trusted ingress secret is invalid")
    return secret


def verify_trusted_ingress_token(expected_secret: str, actual_token: object) -> bool:
    """以恒定时间比较实际令牌与期望密钥，密钥为空时恒为 False。"""
    actual = str(actual_token or "")
    return bool(expected_secret) and hmac.compare_digest(actual, expected_secret)


__all__ = [
    "TRUSTED_INGRESS_SECRET_FILE_ENVIRONMENT",
    "TRUSTED_INGRESS_TOKEN_META_KEY",
    "TRUSTED_INGRESS_VERIFIED_META_KEY",
    "TRUSTED_INGRESS_VERIFIED_VALUE",
    "read_trusted_ingress_secret",
    "verify_trusted_ingress_token",
]
