"""审计内容敏感信息脱敏。

集中维护正则规则，扫描 ``content`` 字段中的密码、令牌、API Key、
邮箱和手机号，并替换为 ``[REDACTED_<TYPE>]``。仅在读路径上调用，
原始数据库内容保持不变。
"""
from __future__ import annotations

import re

# 形如 ``key=value`` / ``"key": "value"`` 等键值对中的敏感字段。
# (?i) 表示不区分大小写；命名分组分别捕获键、分隔符、引号与值。
_SECRET_KEY_PATTERN = re.compile(
    r"(?i)"
    r"(?P<key_quote>[\"']?)"
    r"(?P<key>password|passwd|pwd|secret|token|access_token|refresh_token|"
    r"api[_-]?key|apikey|authorization|auth_token)"
    r"(?P=key_quote)"
    r"(?P<sep>\s*[:=]\s*)"
    r"(?P<val_quote>[\"']?)"
    r"(?P<val>(?:Bearer\s+)?[^\s,;\"'{}]+)"
    r"(?P=val_quote)"
)

# 邮箱地址正则。
_EMAIL_PATTERN = re.compile(
    r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b"
)

# 中国大陆手机号（11 位，1 开头，第二位 3-9）。
_PHONE_PATTERN = re.compile(
    r"(?<!\d)1[3-9]\d{9}(?!\d)"
)


# 敏感字段名集合，用于递归脱敏嵌套字典（按小写比较）。
SENSITIVE_KEYS = frozenset({
    'password', 'passwd', 'pwd', 'token', 'node_token', 'client_token', 'server_token',
    'access', 'refresh', 'authorization', 'secret', 'secret_key', 'api_key', 'private_key',
    'credential', 'cookie', 'session_id', 'otp', 'otp_code', 'recovery_code',
})

# 敏感字段名片段，用于对嵌套字典键名做子串匹配（如 my_token、db_password）。
_SENSITIVE_KEY_PARTS = ('password', 'token', 'secret', 'credential', 'api_key')


def redact_payload(value: object, depth: int = 0) -> object:
    """递归脱敏嵌套 dict/list 结构中的敏感字段。

    Args:
        value: 需要脱敏的原始值，可能是 dict、list 或标量。
        depth: 当前递归深度，用于防止恶意深层嵌套导致栈溢出。

    Returns:
        脱敏后的新对象（不修改原始输入）。敏感字典字段值会被替换为
        ``***REDACTED***``；列表仅保留前 100 个元素以防巨型列表滥用。
    """
    if depth > 8:
        return '<depth-limit>'
    if isinstance(value, dict):
        result: dict = {}
        for key, item in value.items():
            key_str = str(key).lower()
            if key_str in SENSITIVE_KEYS or any(part in key_str for part in _SENSITIVE_KEY_PARTS):
                result[key] = '***REDACTED***'
            else:
                result[key] = redact_payload(item, depth + 1)
        return result
    if isinstance(value, list):
        return [redact_payload(item, depth + 1) for item in value[:100]]
    return value


def _redact_secret_kv(match: re.Match) -> str:
    """将 ``key=value`` 敏感匹配中的值替换为 ``[REDACTED_<TYPE>]``。

    Args:
        match: ``_SECRET_KEY_PATTERN`` 产生的正则匹配对象。

    Returns:
        保留原键、分隔符与引号并将值替换为脱敏占位符后的字符串，或跳过时返回原匹配。
    """
    key_quote = match.group("key_quote")
    val_quote = match.group("val_quote")
    key = match.group("key")
    sep = match.group("sep")
    if ":" in sep and not val_quote and key.lower() != "authorization":
        return match.group(0)
    lowered = key.lower()
    if "token" in lowered or "authorization" in lowered or "auth_token" in lowered:
        label = "TOKEN"
    elif "api" in lowered:
        label = "API_KEY"
    elif "secret" in lowered:
        label = "SECRET"
    else:
        label = "PASSWORD"
    # 保留原始键名、分隔符与引号，仅替换值
    return f"{key_quote}{key}{key_quote}{sep}{val_quote}[REDACTED_{label}]{val_quote}"


def redact(text: str) -> str:
    """对单个文本字符串执行敏感信息脱敏。

    - 密码/令牌/API Key/Secret 形式的 ``k=v`` 或 ``k: v`` 键值对将值替换为对应占位符。
    - 邮箱地址替换为 ``[REDACTED_EMAIL]``。
    - 中国大陆手机号替换为 ``[REDACTED_PHONE]``。
    - 非字符串或空字符串原样返回。

    Args:
        text: 待扫描脱敏的输入字符串。

    Returns:
        脱敏后的字符串；若输入不是非空字符串则原样返回。
    """
    if not isinstance(text, str) or not text:
        return text

    redacted = _SECRET_KEY_PATTERN.sub(_redact_secret_kv, text)
    redacted = _EMAIL_PATTERN.sub("[REDACTED_EMAIL]", redacted)
    redacted = _PHONE_PATTERN.sub("[REDACTED_PHONE]", redacted)
    return redacted


__all__ = ["redact", "redact_payload", "SENSITIVE_KEYS"]
