"""安全校验辅助：敏感字段名集合与敏感值脱敏。"""
from __future__ import annotations

SENSITIVE_FIELD_NAMES = {"token", "password", "authorization", "signature", "node_token", "secret"}


def mask_sensitive_value(key: str, value: object) -> object:
    """按字段名脱敏敏感值：命中敏感字段名集合时替换为 ``***``。

    Args:
        key: 字段名（大小写不敏感）。
        value: 原始值。

    Returns:
        敏感字段返回 ``"***"``，其余原样返回。
    """
    if key.lower() in SENSITIVE_FIELD_NAMES:
        return "***"
    return value

