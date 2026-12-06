"""SDK 共享安全工具。

提供给所有插件复用的脱敏、校验等安全 helper，
避免各插件各自维护副本导致正则集分歧（H9）。
"""
from __future__ import annotations

import re


_SECRET_PATTERNS = (
    (re.compile(r"Bearer\s+[A-Za-z0-9._~+/=-]+", re.IGNORECASE), "Bearer [redacted]"),
    (re.compile(r"x-api-key\s*[:=]\s*[A-Za-z0-9._~+/=-]+", re.IGNORECASE), "x-api-key [redacted]"),
    (re.compile(r"sk-ant-[A-Za-z0-9_-]{6,}", re.IGNORECASE), "sk-ant-[redacted]"),
    (re.compile(r"sk-[A-Za-z0-9_-]{6,}"), "sk-[redacted]"),
    # 通用 secret_key / client_secret / app_secret_key 脱敏
    (re.compile(
        r"(secret[_-]?key|client[_-]?secret|app[_-]?secret[_-]?key|api[_-]?key)"
        r"\s*[:=]\s*['\"]?([A-Za-z0-9._~+/=-]{4,})['\"]?",
        re.IGNORECASE,
    ), r"\1=[redacted]"),
    (re.compile(
        r"(secret[_-]?id)\s*[:=]\s*['\"]?([A-Za-z0-9._~+/=-]{4,})['\"]?",
        re.IGNORECASE,
    ), r"\1=[redacted]"),
)


def sanitize_error(message: str) -> str:
    """脱敏外部服务错误文本，避免把 token/API key 写入日志或响应。"""
    text = str(message or "").replace("\r", " ").replace("\n", " ")
    for pattern, replacement in _SECRET_PATTERNS:
        text = pattern.sub(replacement, text)
    return text


def safe_error(exc: Exception, *, max_length: int = 300) -> str:
    """返回带异常类型且已脱敏、限长的错误描述。"""
    return sanitize_error(f"{type(exc).__name__}: {exc}")[:max_length]


def mask_credential(value: str, *, show_first: int = 4) -> str:
    """对凭据进行脱敏显示，仅保留前 show_first 位，其余用 **** 替代。

    用于日志和 API 响应中对 secret_key / client_secret 等的脱敏展示。
    """
    if not value or not isinstance(value, str):
        return ""
    value = value.strip()
    if len(value) <= show_first:
        return "****"
    return f"{value[:show_first]}****"


__all__ = ["sanitize_error", "safe_error", "mask_credential"]
