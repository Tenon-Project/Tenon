"""审计内容敏感信息脱敏。

集中维护正则规则，扫描 ``content`` 字段中的密码、令牌、API Key、
邮箱和手机号，并替换为 ``[REDACTED_<TYPE>]``。仅在读路径上调用，
原始 DB 内容保持不变。
"""
from __future__ import annotations

import re

# 形如 ``key=value`` / ``"key": "value"`` 等键值对中的敏感字段
# (?i) 大小写不敏感；捕获组 1 为键 + 分隔符前缀，捕获组 2 为值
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

# 邮箱
_EMAIL_PATTERN = re.compile(
    r"(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b"
)

# 中国大陆手机号（11 位，1 开头，第二位 3-9）
_PHONE_PATTERN = re.compile(
    r"(?<!\d)1[3-9]\d{9}(?!\d)"
)


# 敏感字段名集合 — 用于嵌套结构脱敏（递归匹配 dict 中的 key，小写比较）。
SENSITIVE_KEYS = frozenset({
    'password', 'passwd', 'pwd', 'token', 'node_token', 'client_token', 'server_token',
    'access', 'refresh', 'authorization', 'secret', 'secret_key', 'api_key', 'private_key',
    'credential', 'cookie', 'session_id', 'otp', 'otp_code', 'recovery_code',
})

# 敏感字段名片段 — 用于在嵌套 key 中做子串匹配（覆盖形如 my_token、db_password 等衍生字段）。
_SENSITIVE_KEY_PARTS = ('password', 'token', 'secret', 'credential', 'api_key')


def redact_payload(value: object, depth: int = 0) -> object:
    """递归脱敏嵌套 dict/list 结构中的敏感字段。

    Args:
        value: 需要脱敏的原始值，可能是 dict / list / 标量。
        depth: 当前递归深度，用于防止恶意深层嵌套导致栈溢出。

    Returns:
        脱敏后的新对象（不修改原始数据）。dict 中的敏感字段 value 会被替换为
        ``***REDACTED***``；list 中只保留前 100 个元素以防巨型列表滥用。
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
    """将 ``key=value`` 中的 value 替换为 [REDACTED_<TYPE>]，保留原键和分隔符。"""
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
    # 保留原始 key 和分隔符（含可能的引号），仅替换值
    return f"{key_quote}{key}{key_quote}{sep}{val_quote}[REDACTED_{label}]{val_quote}"


def redact(text: str) -> str:
    """对单个字符串执行脱敏。

    - 密码/令牌/API Key/Secret 形式的 ``k=v`` / ``k: v`` → 值替换为占位符
    - 邮箱 → ``[REDACTED_EMAIL]``
    - 中国手机号 → ``[REDACTED_PHONE]``
    - 非字符串原样返回（避免上层调用方需要做空值判断）
    """
    if not isinstance(text, str) or not text:
        return text

    redacted = _SECRET_KEY_PATTERN.sub(_redact_secret_kv, text)
    redacted = _EMAIL_PATTERN.sub("[REDACTED_EMAIL]", redacted)
    redacted = _PHONE_PATTERN.sub("[REDACTED_PHONE]", redacted)
    return redacted


__all__ = ["redact", "redact_payload", "SENSITIVE_KEYS"]
