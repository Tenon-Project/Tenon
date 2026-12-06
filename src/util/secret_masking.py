"""敏感凭据脱敏工具。

提供统一的凭据掩码函数，用于在 API 响应和日志中脱敏处理敏感字段。
"""

# 已知的敏感字段名集合（小写匹配）
_SENSITIVE_FIELD_NAMES = frozenset({
    'secret',
    'secret_key',
    'secret_id',
    'client_secret',
    'app_secret_key',
    'api_secret',
    'api_key',
    'access_key',
    'access_key_id',
    'access_key_secret',
    'access_token',
    'password',
    'token',
    'webhook_url',
    'mentioned_mobile_list',
})


def mask_secret(value: str) -> str:
    """对敏感凭据进行脱敏处理。

    规则：
    - 空值或长度 <= 4：返回 '***'
    - 长度 > 4：保留前 4 位，其余替换为 '*'

    Args:
        value: 需要脱敏的原始字符串。

    Returns:
        脱敏后的字符串。
    """
    if not value:
        return '***'
    value_str = str(value)
    if len(value_str) <= 4:
        return '***'
    return value_str[:4] + '*' * (len(value_str) - 4)


def is_sensitive_field(field_name: str) -> bool:
    """判断字段名是否为敏感字段。

    Args:
        field_name: 字段名（不区分大小写）。

    Returns:
        True 表示该字段包含敏感凭据，应在 API 响应中脱敏。
    """
    return str(field_name).lower() in _SENSITIVE_FIELD_NAMES


def mask_sensitive_fields(data: dict) -> dict:
    """对字典中的敏感字段进行脱敏处理。

    仅处理顶层键值对，不递归嵌套。

    Args:
        data: 原始数据字典。

    Returns:
        脱敏后的新字典（不修改原始数据）。
    """
    if not isinstance(data, dict):
        return data
    return {
        key: mask_secret(value) if is_sensitive_field(key) and isinstance(value, str) else value
        for key, value in data.items()
    }


def mask_sensitive_fields_recursive(data, *, _depth: int = 0):
    """递归对嵌套字典/列表中的敏感字段执行脱敏（最大深度 16，防止异常循环结构）。"""
    if _depth >= 16:
        return data
    if isinstance(data, dict):
        result = {}
        for key, value in data.items():
            if is_sensitive_field(str(key)):
                if isinstance(value, str):
                    result[key] = mask_secret(value)
                elif value is None:
                    result[key] = None
                else:
                    result[key] = '***'
            else:
                result[key] = mask_sensitive_fields_recursive(value, _depth=_depth + 1)
        return result
    if isinstance(data, list):
        return [mask_sensitive_fields_recursive(item, _depth=_depth + 1) for item in data]
    if isinstance(data, tuple):
        return tuple(mask_sensitive_fields_recursive(item, _depth=_depth + 1) for item in data)
    return data
