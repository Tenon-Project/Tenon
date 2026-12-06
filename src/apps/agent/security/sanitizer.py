"""审计正文脱敏。

审计正文会长期保存在对象存储里，把凭据留在里面等于永久存档。因此写入
前必须脱敏。

来源：`plugins/agent-core/backend/security/sanitizer.py`。迁进宿主时做了
两处必要扩展：
1. **支持任意 JSON 结构**（不只是 dict/list 的浅层组合）：Agent 的请求体
   是「消息列表 → 内容块 → 工具参数」的多层嵌套，浅层遍历会漏掉深层
   的密钥。
2. **键名匹配改为按片段而非精确**：`db_password`、`access_token_value`
   这类复合键名必须能命中。

为什么不做「值看起来像密钥就删」的启发式：那会把正常的技术文档误删，
让审计失去可读性。脱敏按**键名**判定，密钥值形态只在文本模式里做兜底
（`sk-xxx` 这类已知前缀）。
"""
from __future__ import annotations

import re
from typing import Mapping, Sequence


#: 键名命中即整值替换的片段（小写比较）。
#: `auth` 用带边界的两个片段表达：命中 `auth_token`/`basic_auth` 这类
#: 凭据键，同时不误伤 `author`/`authority` 等同前缀的普通字段。
SENSITIVE_KEY_FRAGMENTS = (
    "password",
    "passwd",
    "pwd",
    "secret",
    "token",
    "credential",
    "api_key",
    "apikey",
    "api-key",
    "private_key",
    "access_key",
    "secret_key",
    "auth_",
    "_auth",
    "authorization",
    "jwt",
    "cookie",
    "connection_string",
)

#: 值里的已知密钥形态，做兜底替换（键名没命中时）。
SENSITIVE_VALUE_PATTERNS = (
    (re.compile(r'(?i)("[^"\\]*(?:password|passwd|secret|token|credential|api_key|apikey|private_key|cookie|authorization)[^"\\]*"\s*:\s*)"(?:\\.|[^"\\])*"'), r'\1"***REDACTED***"'),
    (re.compile(r"(?i)(password|passwd|pwd)\s*[=:]\s*\S+"), r"\1=***"),
    (re.compile(r"(?i)(api_key|apikey|api-key)\s*[=:]\s*\S+"), r"\1=***"),
    (re.compile(r"(?i)(secret|secret_key)\s*[=:]\s*\S+"), r"\1=***"),
    (re.compile(r"(?i)(token|access_token|refresh_token)\s*[=:]\s*\S+"), r"\1=***"),
    (re.compile(r"(?i)(private_key)\s*[=:]\s*\S+"), r"\1=***"),
    (re.compile(r"(?i)(authorization)\s*[=:]\s*\S+"), r"\1=***"),
    (re.compile(r"(?i)(bearer)\s+\S+"), r"\1 ***"),
    (re.compile(r"(?i)(basic)\s+\S+"), r"\1 ***"),
    (re.compile(r"sk-[a-zA-Z0-9]{20,}"), "sk-***"),
    (re.compile(r"gsk_[a-zA-Z0-9]{20,}"), "gsk_***"),
    (re.compile(r"xai-[a-zA-Z0-9]{20,}"), "xai-***"),
)

#: 替换标记；前端据此显示「已脱敏」。
REDACTED = "***REDACTED***"

#: 递归深度上限；防御构造出来的深层嵌套把栈打爆。
MAX_DEPTH = 32
TOKEN_COUNTER_KEYS = frozenset({"tokens", "input_tokens", "output_tokens", "request_tokens", "response_tokens", "total_tokens", "cached_tokens", "cache_read_tokens", "cache_write_tokens", "cache_read_input_tokens", "cache_creation_input_tokens", "reasoning_tokens", "max_tokens", "max_output_tokens", "context_window_tokens", "remaining_tokens", "consumed_tokens", "budget_tokens", "estimated_tokens", "token_count"})


def is_sensitive_key(key: str) -> bool:
    """键名是否表示敏感值。

    Parameters
    ----------
    key:
        字段名。

    Returns
    -------
    bool
        命中敏感片段返回 True。
    """
    lowered = str(key or "").lower()
    return any(fragment in lowered for fragment in SENSITIVE_KEY_FRAGMENTS)


def sanitize_text(text: str) -> str:
    """替换文本里的已知密钥形态。

    Parameters
    ----------
    text:
        原始文本。

    Returns
    -------
    str
        脱敏后的文本。
    """
    if not text:
        return text
    result = str(text)
    for pattern, replacement in SENSITIVE_VALUE_PATTERNS:
        result = pattern.sub(replacement, result)
    return result


def sanitize_payload(payload: object, *, depth: int = 0) -> object:
    """递归脱敏任意 JSON 结构。

    键名命中敏感片段时整个值被替换；否则对字符串做值形态兜底。
    dict 与 list 递归处理，其余标量原样返回。

    Parameters
    ----------
    payload:
        待脱敏内容。
    depth:
        当前递归深度（内部使用）。

    Returns
    -------
    object
        脱敏后的同构结构。

    Notes
    -----
    超过 `MAX_DEPTH` 时返回固定标记而不是原文——深层嵌套通常是恶意构造，
    原样保留既可能打爆栈也可能绕过脱敏。
    """
    if depth > MAX_DEPTH:
        return REDACTED

    if isinstance(payload, Mapping):
        result: dict[str, object] = {}
        sensitive_target = isinstance(payload.get("path"), str) and is_sensitive_key(payload["path"])
        for key, value in payload.items():
            name = str(key)
            counter = name.lower() in TOKEN_COUNTER_KEYS and isinstance(value, int) and not isinstance(value, bool) and value >= 0
            if (is_sensitive_key(name) and not counter) or sensitive_target and name == "value":
                result[name] = REDACTED
            else:
                result[name] = sanitize_payload(value, depth=depth + 1)
        return result

    if isinstance(payload, (list, tuple)):
        return [sanitize_payload(item, depth=depth + 1) for item in payload]

    if isinstance(payload, str):
        return sanitize_text(payload)

    return payload


def sanitize_bytes(payload: bytes) -> bytes:
    """对字节内容做文本脱敏（按 UTF-8 解码，失败则原样返回）。

    Parameters
    ----------
    payload:
        原始字节。

    Returns
    -------
    bytes
        脱敏后的字节。
    """
    try:
        text = payload.decode("utf-8")
    except UnicodeDecodeError:
        # 二进制内容无法按文本脱敏；这类内容本来也不该进审计正文。
        return payload
    return sanitize_text(text).encode("utf-8")


__all__ = [
    "MAX_DEPTH",
    "REDACTED",
    "SENSITIVE_KEY_FRAGMENTS",
    "is_sensitive_key",
    "sanitize_bytes",
    "sanitize_payload",
    "sanitize_text",
]
