"""协议转换层的公开入口。

上层（HTTP 中转、未来的批量任务）只应 import 这个模块，不直接依赖各格式的
实现细节。核心 API 与 llama-swap 的 `pkg/dialect` 保持同构：

- `convert_request(source, target, body, model=None)` 请求体转换
- `convert_response(source, target, body)` 响应体转换
- `StreamConverter` 流式转换（有状态）
- `error_envelope` 错误归一
"""
from __future__ import annotations

import json
from typing import Any, Mapping

from . import anthropic_messages, openai_chat, openai_responses
from .errors import describe_upstream_error, envelope, sse_error_frame
from .stream import StreamConverter, StreamOptions
from .types import (
    ConversionError,
    Diagnostic,
    Event,
    EventKind,
    FinishReason,
    Format,
    FormatKind,
    Frame,
    Message,
    Part,
    PartKind,
    ReasoningConfig,
    Request,
    Response,
    ResponseFormat,
    Role,
    StreamError,
    Tool,
    ToolChoice,
    ToolChoiceMode,
    Usage,
    estimate_tokens,
)


def decode_request(
    source: Format,
    body: bytes | str | Mapping[str, Any],
) -> tuple[Request, list[Diagnostic]]:
    """把任意格式的请求体解码为 canonical 表示。

    Parameters
    ----------
    source:
        源格式。
    body:
        请求体（字节、文本或已解析的 dict）。

    Returns
    -------
    tuple[Request, list[Diagnostic]]
        规范化请求与转换诊断。

    Raises
    ------
    ConversionError
        格式不受支持或请求结构非法时抛出。
    """
    payload = _ensure_mapping(body)
    if source is Format.OPENAI_CHAT:
        return openai_chat.decode_request(payload)
    if source is Format.ANTHROPIC_MESSAGES:
        return anthropic_messages.decode_request(payload)
    if source is Format.OPENAI_RESPONSES:
        return openai_responses.decode_request(payload)
    raise ConversionError("unsupported_format", f"不支持的请求格式: {source}")


def encode_request(
    request: Request,
    target: Format,
    *,
    model: str = "",
    stream: bool | None = None,
) -> tuple[dict[str, Any], list[Diagnostic]]:
    """把 canonical 请求编码为目标格式。

    Parameters
    ----------
    request:
        规范化请求。
    target:
        目标格式。
    model:
        写入请求体的模型名；为空时沿用请求自带。
    stream:
        是否流式；None 时沿用请求自带。

    Returns
    -------
    tuple[dict[str, Any], list[Diagnostic]]
        目标格式请求体与诊断。
    """
    if target is Format.OPENAI_CHAT:
        return openai_chat.encode_request(request, model=model, stream=stream)
    if target is Format.ANTHROPIC_MESSAGES:
        return anthropic_messages.encode_request(request, model=model, stream=stream)
    if target is Format.OPENAI_RESPONSES:
        return openai_responses.encode_request(request, model=model, stream=stream)
    raise ConversionError("unsupported_format", f"不支持的目标格式: {target}")


def convert_request(
    source: Format,
    target: Format,
    body: bytes | str | Mapping[str, Any],
    *,
    model: str = "",
    stream: bool | None = None,
) -> tuple[dict[str, Any], list[Diagnostic], Request]:
    """一步完成请求的跨格式转换。

    Parameters
    ----------
    source:
        客户端发来的格式。
    target:
        上游要求的格式。
    body:
        请求体。
    model:
        上游模型名；为空沿用客户端指定。
    stream:
        是否流式；None 沿用客户端请求。

    Returns
    -------
    tuple[dict[str, Any], list[Diagnostic], Request]
        上游请求体、诊断、以及解析出的 canonical 请求（供响应转换复用）。
    """
    request, decode_diagnostics = decode_request(source, body)
    encoded, encode_diagnostics = encode_request(
        request, target, model=model, stream=stream,
    )
    return encoded, decode_diagnostics + encode_diagnostics, request


def decode_response(
    source: Format,
    body: bytes | str | Mapping[str, Any],
) -> tuple[Response, list[Diagnostic]]:
    """把任意格式的响应体解码为 canonical 表示。"""
    payload = _ensure_mapping(body)
    if source is Format.OPENAI_CHAT:
        return openai_chat.decode_response(payload)
    if source is Format.ANTHROPIC_MESSAGES:
        return anthropic_messages.decode_response(payload)
    if source is Format.OPENAI_RESPONSES:
        return openai_responses.decode_response(payload)
    raise ConversionError("unsupported_format", f"不支持的响应格式: {source}")


def encode_response(
    response: Response,
    target: Format,
) -> tuple[dict[str, Any], list[Diagnostic]]:
    """把 canonical 响应编码为目标格式。"""
    if target is Format.OPENAI_CHAT:
        return openai_chat.encode_response(response)
    if target is Format.ANTHROPIC_MESSAGES:
        return anthropic_messages.encode_response(response)
    if target is Format.OPENAI_RESPONSES:
        return openai_responses.encode_response(response)
    raise ConversionError("unsupported_format", f"不支持的目标格式: {target}")


def convert_response(
    source: Format,
    target: Format,
    body: bytes | str | Mapping[str, Any],
) -> tuple[dict[str, Any], list[Diagnostic]]:
    """一步完成响应体的跨格式转换。"""
    response, decode_diagnostics = decode_response(source, body)
    encoded, encode_diagnostics = encode_response(response, target)
    return encoded, decode_diagnostics + encode_diagnostics


def _ensure_mapping(body: bytes | str | Mapping[str, Any]) -> Mapping[str, Any]:
    """把请求/响应体统一成 dict。

    Parameters
    ----------
    body:
        字节、文本或 dict。

    Returns
    -------
    Mapping[str, Any]
        解析后的对象。

    Raises
    ------
    ConversionError
        内容不是合法 JSON 对象时抛出。
    """
    if isinstance(body, Mapping):
        return body
    text = body.decode("utf-8", "replace") if isinstance(body, bytes) else str(body or "")
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError as error:
        raise ConversionError(
            "invalid_json",
            f"报文不是合法 JSON: {error.msg}",
        ) from error
    if not isinstance(parsed, Mapping):
        raise ConversionError("invalid_payload", "报文必须是 JSON 对象")
    return parsed


__all__ = [
    "ConversionError",
    "Diagnostic",
    "Event",
    "EventKind",
    "FinishReason",
    "Format",
    "FormatKind",
    "Frame",
    "Message",
    "Part",
    "PartKind",
    "ReasoningConfig",
    "Request",
    "Response",
    "ResponseFormat",
    "Role",
    "StreamConverter",
    "StreamError",
    "StreamOptions",
    "Tool",
    "ToolChoice",
    "ToolChoiceMode",
    "Usage",
    "convert_request",
    "convert_response",
    "decode_request",
    "decode_response",
    "describe_upstream_error",
    "encode_request",
    "encode_response",
    "error_envelope",
    "estimate_tokens",
    "sse_error_frame",
]


def error_envelope(error: StreamError, target: Format, status: int) -> dict[str, Any]:
    """兼容别名：见 `errors.envelope`。"""
    return envelope(error, target, status)