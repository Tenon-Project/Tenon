"""把上游错误归一成目标格式的错误信封。

为什么必须做：上游 Anthropic 的 401/429/500 与 OpenAI 的错误结构不同，
客户端 SDK 靠结构判断"是否可重试"。原样透传会让 OpenAI SDK 拿到 Anthropic
的错误体后认不出 429，于是不做退避直接失败。

参照 llama-swap `codec.ErrorEnvelope`。
"""
from __future__ import annotations

import json
from typing import Any, Mapping

from .types import Format, StreamError


#: HTTP 状态 → 各格式的错误类型。
_ANTHROPIC_ERROR_TYPES = {
    400: "invalid_request_error",
    401: "authentication_error",
    403: "permission_error",
    404: "not_found_error",
    413: "request_too_large",
    429: "rate_limit_error",
    500: "api_error",
    502: "api_error",
    503: "overloaded_error",
    504: "api_error",
}

_OPENAI_ERROR_TYPES = {
    400: "invalid_request_error",
    401: "authentication_error",
    403: "permission_error",
    404: "not_found_error",
    413: "invalid_request_error",
    429: "rate_limit_error",
    500: "server_error",
    502: "server_error",
    503: "server_error",
    504: "server_error",
}


def describe_upstream_error(body: bytes | str, status: int) -> StreamError:
    """从上游错误体里提取可读信息。

    Parameters
    ----------
    body:
        上游原始错误体（字节或文本）。
    status:
        HTTP 状态码。

    Returns
    -------
    StreamError
        归一后的错误描述；无法解析时只保留状态。
    """
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body or "")
    error_type = ""
    code = ""
    message = ""
    if text:
        try:
            payload = json.loads(text)
        except json.JSONDecodeError:
            payload = None
        if isinstance(payload, Mapping):
            # Anthropic: {"type":"error","error":{"type":...,"message":...}}
            # OpenAI:   {"error":{"message":...,"type":...,"code":...}}
            inner = payload.get("error")
            inner = inner if isinstance(inner, Mapping) else payload
            error_type = str(inner.get("type") or payload.get("type") or "")
            code = str(inner.get("code") or "")
            message = str(inner.get("message") or "")
        elif not message:
            # 非 JSON 时保留原文（截断），比只给状态码有用。
            message = text.strip()[:500]
    return StreamError(
        type=error_type or f"http_{status}",
        code=code,
        message=message or f"上游返回 HTTP {status}",
        status=str(status),
    )


def envelope(error: StreamError, target: Format, status: int) -> dict[str, Any]:
    """把规范化错误编码成目标格式的错误信封。

    Parameters
    ----------
    error:
        规范化错误。
    target:
        客户端期望的格式。
    status:
        要返回给客户端的 HTTP 状态码。

    Returns
    -------
    dict[str, Any]
        目标格式的错误响应体。
    """
    if target is Format.ANTHROPIC_MESSAGES:
        return {
            "type": "error",
            "error": {
                "type": _ANTHROPIC_ERROR_TYPES.get(status, error.type or "api_error"),
                "message": error.message,
            },
        }
    # Chat 与 Responses 共用 OpenAI 的错误形状。
    body: dict[str, Any] = {
        "error": {
            "message": error.message,
            "type": _OPENAI_ERROR_TYPES.get(status, error.type or "server_error"),
            "param": None,
        },
    }
    if error.code:
        body["error"]["code"] = error.code
    return body


def sse_error_frame(error: StreamError, target: Format, status: int) -> str:
    """流式场景下的错误帧文本。

    Parameters
    ----------
    error:
        规范化错误。
    target:
        客户端期望的格式。
    status:
        HTTP 状态码。

    Returns
    -------
    str
        已序列化的 SSE data 载荷（不含 `data:` 前缀）。
    """
    return json.dumps(envelope(error, target, status), ensure_ascii=False)


__all__ = ["describe_upstream_error", "envelope", "sse_error_frame"]