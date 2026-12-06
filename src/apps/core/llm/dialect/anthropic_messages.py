"""Anthropic Messages 与 canonical 表示互转。

参照 llama-swap `pkg/dialect/internal/codec` 的 Claude 部分。保留的关键约束：

- **`max_tokens` 必填**：Anthropic 强制要求，缺失时补默认值并出 Diagnostic
- **`stop_sequences` 最多 4 条**：超出需截断并告知
- **`cache_control` 打断点**：Anthropic 独有，其它目标需报丢失
- **`thinking.budget_tokens`**：与 OpenAI 的 `reasoning_effort` 不互通，
  强行折算会产生用户没要求的成本，因此只做同语义传递
- **`tool_result` 必须带 `tool_use_id`**：空值会被厂商拒绝
- **thinking 模式回放**：带工具调用的 assistant 轮若缺少 thinking 块，
  部分厂商会拒绝
"""
from __future__ import annotations

import json
from typing import Any, Mapping

from .types import (
    ConversionError,
    Diagnostic,
    FinishReason,
    Format,
    FormatKind,
    Message,
    Part,
    PartKind,
    ReasoningConfig,
    Request,
    Response,
    ResponseFormat,
    Role,
    Tool,
    ToolChoice,
    ToolChoiceMode,
    Usage,
)

#: Anthropic 单次最多 4 条停止序列。
MAX_STOP_SEQUENCES = 4
#: `max_tokens` 缺失时使用的默认值。
DEFAULT_MAX_TOKENS = 4096

#: canonical 结束原因 → Anthropic `stop_reason`。
_FINISH_TO_CLAUDE = {
    FinishReason.STOP: "end_turn",
    FinishReason.LENGTH: "max_tokens",
    FinishReason.TOOL_USE: "tool_use",
    FinishReason.STOP_SEQUENCE: "stop_sequence",
    FinishReason.CONTENT_FILTER: "end_turn",
    FinishReason.OTHER: "end_turn",
}

#: Anthropic `stop_reason` → canonical。
_CLAUDE_TO_FINISH = {
    "end_turn": FinishReason.STOP,
    "max_tokens": FinishReason.LENGTH,
    "tool_use": FinishReason.TOOL_USE,
    "stop_sequence": FinishReason.STOP_SEQUENCE,
    "pause_turn": FinishReason.STOP,
    "refusal": FinishReason.CONTENT_FILTER,
}


def _as_dict(value: Any) -> dict[str, Any]:
    """安全转 dict。"""
    return dict(value) if isinstance(value, Mapping) else {}


def _as_list(value: Any) -> list[Any]:
    """安全转 list。"""
    return list(value) if isinstance(value, (list, tuple)) else []


def _string(value: Any) -> str:
    """安全转字符串。"""
    return "" if value is None else str(value)


def _int_or_none(value: Any) -> int | None:
    """转 int；不可解析返回 None。"""
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def _float_or_none(value: Any) -> float | None:
    """转 float；不可解析返回 None。"""
    if value is None or isinstance(value, bool):
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _parse_arguments(raw: str, diagnostics: list[Diagnostic], path: str) -> Mapping[str, Any] | None:
    """解析工具参数 JSON 对象。"""
    text = str(raw or "").strip()
    if not text:
        return None
    try:
        parsed = json.loads(text)
    except json.JSONDecodeError:
        diagnostics.append(Diagnostic(
            code="invalid_tool_arguments",
            message="工具参数不是合法 JSON，已保留原始文本",
            path=path,
        ))
        return None
    if not isinstance(parsed, Mapping):
        diagnostics.append(Diagnostic(
            code="invalid_tool_arguments",
            message="工具参数不是 JSON 对象",
            path=path,
        ))
        return None
    return dict(parsed)


def decode_content(
    content: Any,
    diagnostics: list[Diagnostic],
    path: str,
) -> list[Part]:
    """解析 Anthropic 的 content 块数组。

    Parameters
    ----------
    content:
        字符串或块数组。
    diagnostics:
        无法表达的块追加说明。
    path:
        字段路径。

    Returns
    -------
    list[Part]
        规范化片段列表。
    """
    if content is None:
        return []
    if isinstance(content, str):
        return [Part.text_part(content)] if content else []

    parts: list[Part] = []
    for index, item in enumerate(_as_list(content)):
        if isinstance(item, str):
            if item:
                parts.append(Part.text_part(item))
            continue
        block = _as_dict(item)
        block_type = _string(block.get("type")).strip()

        if block_type == "text":
            text = _string(block.get("text"))
            if text:
                parts.append(Part.text_part(text))
            continue

        if block_type == "image":
            source = _as_dict(block.get("source"))
            source_type = _string(source.get("type")).strip()
            if source_type == "base64":
                parts.append(Part(
                    kind=PartKind.IMAGE,
                    media_type=_string(source.get("media_type")),
                    data=_string(source.get("data")),
                ))
            elif source_type == "url":
                parts.append(Part(kind=PartKind.IMAGE, url=_string(source.get("url"))))
            else:
                diagnostics.append(Diagnostic(
                    code="unsupported_image_source",
                    message=f"不支持的图片源类型: {source_type or '(空)'}",
                    path=f"{path}[{index}]",
                ))
            continue

        if block_type == "tool_use":
            input_value = block.get("input")
            parts.append(Part(
                kind=PartKind.TOOL_CALL,
                tool_call_id=_string(block.get("id")),
                tool_name=_string(block.get("name")),
                arguments=dict(input_value) if isinstance(input_value, Mapping) else None,
                arguments_text=(
                    json.dumps(input_value, ensure_ascii=False)
                    if isinstance(input_value, Mapping) else ""
                ),
            ))
            continue

        if block_type == "tool_result":
            inner = decode_content(
                block.get("content"), diagnostics, f"{path}[{index}].content",
            )
            parts.append(Part(
                kind=PartKind.TOOL_RESULT,
                tool_call_id=_string(block.get("tool_use_id")),
                is_error=bool(block.get("is_error")),
                content=tuple(inner),
            ))
            continue

        if block_type in ("thinking", "redacted_thinking"):
            parts.append(Part(
                kind=PartKind.REASONING,
                text=_string(block.get("thinking")),
                signature=_string(block.get("signature")),
                redacted=block_type == "redacted_thinking",
                data=_string(block.get("data")),
            ))
            continue

        diagnostics.append(Diagnostic(
            code="unsupported_content_block",
            message=f"不支持的 content 块类型: {block_type or '(空)'}",
            path=f"{path}[{index}]",
        ))
    return parts


def _count_cache_breakpoints(blocks: Any) -> int:
    """统计块数组里的 `cache_control` 标记数。"""
    return sum(
        1 for item in _as_list(blocks)
        if isinstance(item, Mapping) and item.get("cache_control")
    )


def decode_tools(raw: Any, diagnostics: list[Diagnostic]) -> list[Tool]:
    """解析 Anthropic 的 tools 数组。

    Anthropic 用 `input_schema`，canonical 用 `parameters`。
    """
    tools: list[Tool] = []
    for index, item in enumerate(_as_list(raw)):
        block = _as_dict(item)
        name = _string(block.get("name")).strip()
        if not name:
            diagnostics.append(Diagnostic(
                code="invalid_tool",
                message="工具缺少 name，已忽略",
                path=f"tools[{index}]",
            ))
            continue
        schema = block.get("input_schema")
        tools.append(Tool(
            name=name,
            description=_string(block.get("description")),
            parameters=dict(schema) if isinstance(schema, Mapping) else None,
        ))
    return tools


def decode_tool_choice(raw: Any) -> ToolChoice | None:
    """解析 Anthropic 的 tool_choice。"""
    if raw is None:
        return None
    block = _as_dict(raw)
    choice_type = _string(block.get("type")).strip()
    disable_parallel = (
        block.get("disable_parallel_tool_use")
        if isinstance(block.get("disable_parallel_tool_use"), bool) else None
    )
    if choice_type == "auto":
        return ToolChoice(mode=ToolChoiceMode.AUTO, disable_parallel=disable_parallel)
    if choice_type == "any":
        return ToolChoice(mode=ToolChoiceMode.REQUIRED, disable_parallel=disable_parallel)
    if choice_type == "none":
        return ToolChoice(mode=ToolChoiceMode.NONE, disable_parallel=disable_parallel)
    if choice_type == "tool":
        return ToolChoice(
            mode=ToolChoiceMode.TOOL,
            name=_string(block.get("name")),
            disable_parallel=disable_parallel,
        )
    return None


def decode_reasoning(body: Mapping[str, Any], diagnostics: list[Diagnostic]) -> ReasoningConfig | None:
    """解析 Anthropic 的 thinking 与 output_config.effort。"""
    thinking = body.get("thinking")
    output_config = _as_dict(body.get("output_config"))
    effort = _string(output_config.get("effort")).strip()

    if not isinstance(thinking, Mapping):
        return ReasoningConfig(effort=effort) if effort else None

    thinking_type = _string(thinking.get("type")).strip()
    if thinking_type == "disabled":
        return ReasoningConfig(effort=effort, enabled=False)
    if thinking_type == "enabled":
        budget = _int_or_none(thinking.get("budget_tokens"))
        if budget is None:
            diagnostics.append(Diagnostic(
                code="invalid_thinking_budget",
                message="thinking 已启用但缺少 budget_tokens",
                path="thinking.budget_tokens",
            ))
        return ReasoningConfig(effort=effort, budget_tokens=budget, enabled=True)
    return ReasoningConfig(effort=effort) if effort else None


def decode_request(body: Mapping[str, Any]) -> tuple[Request, list[Diagnostic]]:
    """把 Anthropic Messages 请求体解码为 canonical 表示。

    Parameters
    ----------
    body:
        已解析的请求 JSON。

    Returns
    -------
    tuple[Request, list[Diagnostic]]
        规范化请求与诊断。

    Raises
    ------
    ConversionError
        请求结构无法解析时抛出。
    """
    if not isinstance(body, Mapping):
        raise ConversionError("invalid_request", "请求体必须是 JSON 对象")

    diagnostics: list[Diagnostic] = []
    system_parts = decode_content(body.get("system"), diagnostics, "system")
    cache_breakpoints = _count_cache_breakpoints(body.get("system"))

    messages: list[Message] = []
    for index, raw_message in enumerate(_as_list(body.get("messages"))):
        if not isinstance(raw_message, Mapping):
            diagnostics.append(Diagnostic(
                code="invalid_message",
                message="message 不是对象，已丢弃",
                path=f"messages[{index}]",
            ))
            continue
        message = dict(raw_message)
        raw_content = message.get("content")
        cache_breakpoints += _count_cache_breakpoints(raw_content)
        parts = decode_content(raw_content, diagnostics, f"messages[{index}].content")
        role = Role.ASSISTANT if _string(message.get("role")).strip() == "assistant" else Role.USER
        if not parts and role is not Role.ASSISTANT:
            continue
        messages.append(Message(
            role=role,
            parts=tuple(parts),
            name=_string(message.get("name")),
        ))

    metadata = _as_dict(body.get("metadata"))
    # canonical Request 没有 top_k 字段（OpenAI 无此参数），但 Anthropic 与
    # Gemini 都有。放进 extra 让同格式目标原样保留，跨格式目标按需诊断。
    extra: dict[str, Any] = {}
    top_k = _int_or_none(body.get("top_k"))
    if top_k is not None:
        extra["top_k"] = top_k

    request = Request(
        model=_string(body.get("model")),
        stream=bool(body.get("stream")),
        system=tuple(system_parts),
        messages=tuple(messages),
        tools=tuple(decode_tools(body.get("tools"), diagnostics)),
        tool_choice=decode_tool_choice(body.get("tool_choice")),
        parallel_tools=(
            not bool(body.get("tool_choice", {}).get("disable_parallel_tool_use"))
            if isinstance(body.get("tool_choice"), Mapping)
            and "disable_parallel_tool_use" in body.get("tool_choice", {}) else None
        ),
        max_tokens=_int_or_none(body.get("max_tokens")),
        temperature=_float_or_none(body.get("temperature")),
        top_p=_float_or_none(body.get("top_p")),
        stop=tuple(
            item for item in _as_list(body.get("stop_sequences"))
            if isinstance(item, str) and item
        ),
        user=_string(metadata.get("user_id")),
        metadata={str(key): str(value) for key, value in metadata.items() if value is not None},
        response_format=_decode_response_format(body),
        reasoning=decode_reasoning(body, diagnostics),
        cache_breakpoints=cache_breakpoints,
        extra=extra,
    )
    return request, diagnostics


def _decode_response_format(body: Mapping[str, Any]) -> ResponseFormat | None:
    """从 output_config.format 解析结构化输出格式。"""
    output_config = _as_dict(body.get("output_config"))
    fmt = _as_dict(output_config.get("format"))
    fmt_type = _string(fmt.get("type")).strip()
    if fmt_type == "json_schema":
        schema = fmt.get("schema")
        return ResponseFormat(
            kind=FormatKind.JSON_SCHEMA,
            schema=dict(schema) if isinstance(schema, Mapping) else None,
        )
    if fmt_type == "json_object":
        return ResponseFormat(kind=FormatKind.JSON_OBJECT)
    return None


def encode_content(parts: tuple[Part, ...], diagnostics: list[Diagnostic]) -> list[dict[str, Any]]:
    """把 canonical 片段编码为 Anthropic content 块数组。

    Parameters
    ----------
    parts:
        待编码片段。
    diagnostics:
        无法表达的片段追加说明。

    Returns
    -------
    list[dict[str, Any]]
        Anthropic content 块。
    """
    blocks: list[dict[str, Any]] = []
    for part in parts:
        if part.kind is PartKind.TEXT:
            if part.text:
                blocks.append({"type": "text", "text": part.text})
        elif part.kind is PartKind.IMAGE:
            if part.data:
                blocks.append({
                    "type": "image",
                    "source": {
                        "type": "base64",
                        "media_type": part.media_type or "image/png",
                        "data": part.data,
                    },
                })
            elif part.url:
                blocks.append({
                    "type": "image",
                    "source": {"type": "url", "url": part.url},
                })
        elif part.kind is PartKind.TOOL_CALL:
            blocks.append({
                "type": "tool_use",
                "id": part.tool_call_id,
                "name": part.tool_name,
                "input": dict(part.arguments or {}),
            })
        elif part.kind is PartKind.TOOL_RESULT:
            if not part.tool_call_id:
                # 空 tool_use_id 会被 Anthropic 拒绝，必须丢弃并说明。
                diagnostics.append(Diagnostic(
                    code="orphan_tool_result",
                    message="工具结果缺少 tool_use_id，Anthropic 会拒绝该请求，已丢弃",
                    path="tool_result",
                ))
                continue
            inner = encode_content(part.content, diagnostics)
            blocks.append({
                "type": "tool_result",
                "tool_use_id": part.tool_call_id,
                "content": inner or [{"type": "text", "text": ""}],
                **({"is_error": True} if part.is_error else {}),
            })
        elif part.kind is PartKind.REASONING:
            if part.redacted:
                blocks.append({"type": "redacted_thinking", "data": part.data})
            elif part.text or part.signature:
                blocks.append({
                    "type": "thinking",
                    "thinking": part.text,
                    **({"signature": part.signature} if part.signature else {}),
                })
    return blocks


def encode_request(
    request: Request,
    *,
    model: str = "",
    stream: bool | None = None,
) -> tuple[dict[str, Any], list[Diagnostic]]:
    """把 canonical 请求编码为 Anthropic Messages 请求体。

    Parameters
    ----------
    request:
        规范化请求。
    model:
        目标模型名；为空时用 `request.model`。
    stream:
        是否流式；None 时沿用 `request.stream`。

    Returns
    -------
    tuple[dict[str, Any], list[Diagnostic]]
        请求体与诊断。

    Raises
    ------
    ConversionError
        请求无法用 Anthropic 格式表达时抛出。
    """
    diagnostics: list[Diagnostic] = []
    target_model = model or request.model
    if not target_model.strip():
        raise ConversionError("missing_model", "必须提供目标模型名")
    if request.n is not None and request.n > 1:
        raise ConversionError(
            "n_unsupported",
            f"Anthropic Messages 只返回单条消息，n={request.n} 无法转换",
        )

    max_tokens = request.max_tokens or 0
    if max_tokens <= 0:
        max_tokens = DEFAULT_MAX_TOKENS
        diagnostics.append(Diagnostic(
            code="max_tokens_defaulted",
            message=f"Anthropic Messages 要求 max_tokens，已使用默认值 {DEFAULT_MAX_TOKENS}",
            path="max_tokens",
        ))

    messages: list[dict[str, Any]] = []
    for message in request.messages:
        if message.role is Role.SYSTEM:
            # 中段的 system 在 Anthropic 里没有对应位置，并入下一条 user。
            diagnostics.append(Diagnostic(
                code="system_message_reordered",
                message="Anthropic 只支持顶层 system，中段 system 已并入消息序列",
                path="messages",
            ))
        blocks = encode_content(message.parts, diagnostics)
        if not blocks and message.role is not Role.ASSISTANT:
            continue
        messages.append({
            "role": "assistant" if message.role is Role.ASSISTANT else "user",
            "content": blocks or [{"type": "text", "text": ""}],
        })

    body: dict[str, Any] = {
        "model": target_model,
        "max_tokens": max_tokens,
        "messages": messages,
    }
    if request.system:
        system_blocks = encode_content(request.system, diagnostics)
        if system_blocks:
            # 全文本时用字符串形式，兼容性最好。
            if all(block.get("type") == "text" for block in system_blocks):
                body["system"] = "".join(block.get("text", "") for block in system_blocks)
            else:
                body["system"] = system_blocks

    if stream if stream is not None else request.stream:
        body["stream"] = True
    if request.temperature is not None:
        # Anthropic 的 temperature 上限是 1.0。
        if request.temperature > 1.0:
            diagnostics.append(Diagnostic(
                code="temperature_clamped",
                message=f"Anthropic temperature 上限为 1.0，已从 {request.temperature} 收敛",
                path="temperature",
            ))
            body["temperature"] = 1.0
        else:
            body["temperature"] = request.temperature
    if request.top_p is not None:
        body["top_p"] = request.top_p
    top_k = _int_or_none(request.extra.get("top_k"))
    if top_k is not None:
        body["top_k"] = top_k
    if request.stop:
        if len(request.stop) > MAX_STOP_SEQUENCES:
            diagnostics.append(Diagnostic(
                code="stop_sequences_truncated",
                message=f"Anthropic 最多接受 {MAX_STOP_SEQUENCES} 条停止序列，已截断",
                path="stop_sequences",
            ))
        body["stop_sequences"] = list(request.stop[:MAX_STOP_SEQUENCES])

    if request.tools:
        body["tools"] = [
            {
                "name": tool.name,
                "description": tool.description,
                "input_schema": dict(tool.parameters or {"type": "object", "properties": {}}),
            }
            for tool in request.tools
        ]
    if request.tool_choice is not None:
        choice = request.tool_choice
        encoded: dict[str, Any] = {}
        if choice.mode is ToolChoiceMode.AUTO:
            encoded["type"] = "auto"
        elif choice.mode is ToolChoiceMode.NONE:
            encoded["type"] = "none"
        elif choice.mode is ToolChoiceMode.REQUIRED:
            encoded["type"] = "any"
        elif choice.mode is ToolChoiceMode.TOOL and choice.name:
            encoded = {"type": "tool", "name": choice.name}
        if choice.disable_parallel is not None:
            encoded["disable_parallel_tool_use"] = choice.disable_parallel
        if encoded:
            body["tool_choice"] = encoded
    elif request.parallel_tools is False:
        body["tool_choice"] = {"type": "auto", "disable_parallel_tool_use": True}

    if request.reasoning is not None:
        if request.reasoning.enabled is False:
            body["thinking"] = {"type": "disabled"}
        elif request.reasoning.budget_tokens is not None:
            body["thinking"] = {
                "type": "enabled",
                "budget_tokens": request.reasoning.budget_tokens,
            }
        elif request.reasoning.effort:
            # effort 是 OpenAI 语义，Anthropic 不认识；放进 output_config
            # 让支持的版本消费，不支持的会忽略。
            body["output_config"] = {"effort": request.reasoning.effort}

    if request.response_format is not None and request.response_format.kind is FormatKind.JSON_SCHEMA:
        output_config = dict(body.get("output_config") or {})
        output_config["format"] = {
            "type": "json_schema",
            "schema": dict(request.response_format.schema or {}),
        }
        body["output_config"] = output_config

    if request.metadata.get("user_id"):
        body["metadata"] = {"user_id": request.metadata["user_id"]}
    elif request.user:
        body["metadata"] = {"user_id": request.user}

    # 以下参数 Anthropic 不支持，必须明确告知而不是静默丢。
    if request.seed is not None:
        diagnostics.append(Diagnostic(
            code="seed_dropped",
            message="Anthropic Messages 没有 seed 参数",
            path="seed",
        ))
    if request.presence_penalty is not None or request.frequency_penalty is not None:
        diagnostics.append(Diagnostic(
            code="penalty_dropped",
            message="Anthropic Messages 没有 presence/frequency penalty 参数",
            path="penalty",
        ))
    if request.n is not None and request.n == 1:
        pass  # n=1 是默认行为，无需诊断
    return body, diagnostics


def decode_response(body: Mapping[str, Any]) -> tuple[Response, list[Diagnostic]]:
    """把 Anthropic Messages 响应体解码为 canonical 表示。

    Parameters
    ----------
    body:
        已解析的响应 JSON。

    Returns
    -------
    tuple[Response, list[Diagnostic]]
        规范化响应与诊断。
    """
    diagnostics: list[Diagnostic] = []
    parts = decode_content(body.get("content"), diagnostics, "content")
    raw_usage = _as_dict(body.get("usage"))
    cache_read = _int_or_none(raw_usage.get("cache_read_input_tokens")) or 0
    cache_creation = _int_or_none(raw_usage.get("cache_creation_input_tokens")) or 0
    usage = Usage(
        input_tokens=_int_or_none(raw_usage.get("input_tokens")) or 0,
        output_tokens=_int_or_none(raw_usage.get("output_tokens")) or 0,
        cache_read_tokens=cache_read,
        cache_creation_tokens=cache_creation,
    )
    usage.normalize()

    return Response(
        id=_string(body.get("id")),
        model=_string(body.get("model")),
        parts=tuple(parts),
        finish_reason=_CLAUDE_TO_FINISH.get(
            _string(body.get("stop_reason")).strip(), FinishReason.STOP,
        ),
        stop_sequence=_string(body.get("stop_sequence")),
        usage=usage,
        status="failed" if _string(body.get("type")) == "error" else "completed",
    ), diagnostics


def encode_response(response: Response) -> tuple[dict[str, Any], list[Diagnostic]]:
    """把 canonical 响应编码为 Anthropic Messages 响应体。

    Parameters
    ----------
    response:
        规范化响应。

    Returns
    -------
    tuple[dict[str, Any], list[Diagnostic]]
        响应体与诊断。
    """
    diagnostics: list[Diagnostic] = []
    blocks: list[dict[str, Any]] = []
    for part in response.parts:
        if part.kind is PartKind.TEXT:
            if part.text:
                blocks.append({"type": "text", "text": part.text})
        elif part.kind is PartKind.TOOL_CALL:
            blocks.append({
                "type": "tool_use",
                "id": part.tool_call_id or "toolu_converted",
                "name": part.tool_name,
                "input": dict(part.arguments or {}),
            })
        elif part.kind is PartKind.REASONING:
            if part.redacted:
                blocks.append({"type": "redacted_thinking", "data": part.data})
            elif part.text or part.signature:
                blocks.append({
                    "type": "thinking",
                    "thinking": part.text,
                    **({"signature": part.signature} if part.signature else {}),
                })
        elif part.kind is PartKind.REFUSAL:
            # Anthropic 没有独立的 refusal 块，用文本表达。
            if part.text:
                blocks.append({"type": "text", "text": part.text})
        elif part.kind is PartKind.IMAGE:
            diagnostics.append(Diagnostic(
                code="image_in_response",
                message="响应中的图片无法用 Anthropic 块表达，已丢弃",
                path="content",
            ))

    usage = response.usage
    body: dict[str, Any] = {
        "id": response.id or "msg_converted",
        "type": "message",
        "role": "assistant",
        "model": response.model,
        "content": blocks,
        "stop_reason": _FINISH_TO_CLAUDE.get(response.finish_reason, "end_turn"),
        "usage": {
            "input_tokens": usage.input_tokens,
            "output_tokens": usage.output_tokens,
            **(
                {"cache_read_input_tokens": usage.cache_read_tokens}
                if usage.cache_read_tokens else {}
            ),
            **(
                {"cache_creation_input_tokens": usage.cache_creation_tokens}
                if usage.cache_creation_tokens else {}
            ),
        },
    }
    if response.stop_sequence:
        body["stop_sequence"] = response.stop_sequence
    return body, diagnostics


__all__ = [
    "DEFAULT_MAX_TOKENS",
    "MAX_STOP_SEQUENCES",
    "decode_content",
    "decode_request",
    "decode_response",
    "decode_reasoning",
    "decode_tool_choice",
    "decode_tools",
    "encode_content",
    "encode_request",
    "encode_response",
]