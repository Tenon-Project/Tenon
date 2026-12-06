"""OpenAI Responses 与 canonical 表示互转。

Responses 是三种格式里结构最复杂的一个：`input` 是 item 数组而非 messages，
除普通 message 外还有 `function_call` / `custom_tool_call` /
`function_call_output` / `reasoning` 等 item 类型。

参照 llama-swap `pkg/dialect/internal/codec/decode_request.go:1177` 起。
保留的关键边界：

- **孤儿工具输出回放**：对应调用被丢弃时，输出不能作为 tool_result 留下
  （Chat 与 Anthropic 都要求结果必须应答已声明的调用），改为回放成 user 内容
- **`additional_tools`**：工具可声明在顶层 `tools`，也可作为 `input` 里的
  item，两处要合并成同一列表
- **`custom_tool_call`**：freeform 工具，需要把 `input` 包成 `{"input": ...}`
- **`reasoning` item**：携带加密内容，必须原样保留
"""
from __future__ import annotations

import json
from typing import Any, Mapping

from .types import (
    ConversionError,
    Diagnostic,
    FinishReason,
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

#: Responses 目标能理解就直传的字段。
PASSTHROUGH_FIELDS = (
    "store",
    "prompt_cache_key",
    "prompt_cache_retention",
    "truncation",
    "service_tier",
    "safety_identifier",
    "top_logprobs",
    "include",
    "max_tool_calls",
    "modalities",
    "text",
    "context_management",
)

#: canonical 结束原因 → Responses `status`/`incomplete_details`。
_FINISH_TO_RESPONSES = {
    FinishReason.STOP: "completed",
    FinishReason.LENGTH: "incomplete",
    FinishReason.TOOL_USE: "completed",
    FinishReason.CONTENT_FILTER: "incomplete",
    FinishReason.STOP_SEQUENCE: "completed",
    FinishReason.OTHER: "completed",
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


def _text_parts(value: Any) -> tuple[Part, ...]:
    """把 instructions 文本转成片段。"""
    text = _string(value)
    return (Part.text_part(text),) if text else ()


def _parse_arguments(raw: str, diagnostics: list[Diagnostic], path: str) -> Mapping[str, Any] | None:
    """解析工具参数 JSON。"""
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


def decode_content(content: Any, diagnostics: list[Diagnostic], path: str) -> list[Part]:
    """解析 Responses 的 content（字符串或块数组）。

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
        规范化片段。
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
        if block_type in ("input_text", "output_text", "text"):
            text = _string(block.get("text"))
            if text:
                parts.append(Part.text_part(text))
            continue
        if block_type in ("input_image", "image_url"):
            image = block.get("image_url")
            url = _string(image.get("url")) if isinstance(image, Mapping) else _string(image)
            if url:
                parts.append(Part(kind=PartKind.IMAGE, url=url))
            else:
                diagnostics.append(Diagnostic(
                    code="empty_image",
                    message="图片块缺少 url，已忽略",
                    path=f"{path}[{index}]",
                ))
            continue
        if block_type == "refusal":
            text = _string(block.get("refusal"))
            if text:
                parts.append(Part(kind=PartKind.REFUSAL, text=text))
            continue
        diagnostics.append(Diagnostic(
            code="unsupported_content_part",
            message=f"不支持的 content 块类型: {block_type or '(空)'}",
            path=f"{path}[{index}]",
        ))
    return parts


def decode_tool_output(output: Any, diagnostics: list[Diagnostic], path: str) -> list[Part]:
    """解析工具输出（可能是字符串或内容数组）。"""
    if isinstance(output, str):
        return [Part.text_part(output)] if output else []
    return decode_content(output, diagnostics, path)


def decode_tools(raw: Any, diagnostics: list[Diagnostic]) -> list[Tool]:
    """解析 Responses 的 tools 数组。

    Responses 的工具类型有 `function` 与 `custom`（freeform）两种，
    `custom` 用 `format` 承载语法约束。
    """
    tools: list[Tool] = []
    for index, item in enumerate(_as_list(raw)):
        block = _as_dict(item)
        block_type = _string(block.get("type")).strip()
        name = _string(block.get("name")).strip()
        if not name:
            diagnostics.append(Diagnostic(
                code="invalid_tool",
                message="工具缺少 name，已忽略",
                path=f"tools[{index}]",
            ))
            continue
        if block_type == "function":
            parameters = block.get("parameters")
            tools.append(Tool(
                name=name,
                description=_string(block.get("description")),
                parameters=dict(parameters) if isinstance(parameters, Mapping) else None,
                strict=block.get("strict") if isinstance(block.get("strict"), bool) else None,
            ))
        elif block_type == "custom":
            # freeform 工具：把它表达成只有一个 string 参数的函数，
            # 这样所有下游格式都能调用。
            tools.append(Tool(
                name=name,
                description=_string(block.get("description")),
                parameters={
                    "type": "object",
                    "properties": {
                        "input": {"type": "string", "description": "自由格式输入"},
                    },
                    "required": ["input"],
                },
            ))
        else:
            diagnostics.append(Diagnostic(
                code="unsupported_tool_type",
                message=f"暂不支持的工具类型: {block_type or '(空)'}",
                path=f"tools[{index}]",
            ))
    return tools


def decode_tool_choice(raw: Any, diagnostics: list[Diagnostic]) -> ToolChoice | None:
    """解析 Responses 的 tool_choice。"""
    if raw is None:
        return None
    if isinstance(raw, str):
        mode = {
            "auto": ToolChoiceMode.AUTO,
            "none": ToolChoiceMode.NONE,
            "required": ToolChoiceMode.REQUIRED,
        }.get(raw.strip().lower())
        return ToolChoice(mode=mode) if mode else None
    block = _as_dict(raw)
    name = _string(block.get("name")).strip()
    if name:
        return ToolChoice(mode=ToolChoiceMode.TOOL, name=name)
    return None


def decode_reasoning(body: Mapping[str, Any]) -> ReasoningConfig | None:
    """解析 Responses 的 reasoning 配置。"""
    reasoning = body.get("reasoning")
    if not isinstance(reasoning, Mapping):
        return None
    effort = _string(reasoning.get("effort")).strip()
    summary = _string(reasoning.get("summary")).strip()
    if not effort and not summary:
        return None
    return ReasoningConfig(effort=effort)


def _decode_response_format(body: Mapping[str, Any], diagnostics: list[Diagnostic]) -> ResponseFormat | None:
    """解析 Responses 的 text.format。"""
    text_config = _as_dict(body.get("text"))
    fmt = _as_dict(text_config.get("format"))
    fmt_type = _string(fmt.get("type")).strip()
    if fmt_type == "json_schema":
        schema = fmt.get("schema")
        return ResponseFormat(
            kind=FormatKind.JSON_SCHEMA,
            name=_string(fmt.get("name")),
            schema=dict(schema) if isinstance(schema, Mapping) else None,
            strict=fmt.get("strict") if isinstance(fmt.get("strict"), bool) else None,
        )
    if fmt_type == "json_object":
        return ResponseFormat(kind=FormatKind.JSON_OBJECT)
    return None


def _append_assistant_call(messages: list[Message], part: Part) -> None:
    """把工具调用并入末尾的 assistant 消息（没有则新建）。"""
    if messages and messages[-1].role is Role.ASSISTANT:
        last = messages[-1]
        messages[-1] = Message(
            role=Role.ASSISTANT, parts=last.parts + (part,), name=last.name,
        )
        return
    messages.append(Message(role=Role.ASSISTANT, parts=(part,)))


def decode_request(body: Mapping[str, Any]) -> tuple[Request, list[Diagnostic]]:
    """把 Responses 请求体解码为 canonical 表示。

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
    system_parts = list(_text_parts(body.get("instructions")))
    messages: list[Message] = []
    tools = decode_tools(body.get("tools"), diagnostics)

    raw_input = body.get("input")
    if isinstance(raw_input, str):
        if raw_input:
            messages.append(Message(
                role=Role.USER, parts=(Part.text_part(raw_input),),
            ))
    else:
        #: 记录被丢弃的调用 id，其输出需改为回放成 user 内容。
        dropped_calls: set[str] = set()
        for index, raw_item in enumerate(_as_list(raw_input)):
            if not isinstance(raw_item, Mapping):
                diagnostics.append(Diagnostic(
                    code="invalid_input_item",
                    message="input item 不是对象，已丢弃",
                    path=f"input[{index}]",
                ))
                continue
            item = dict(raw_item)
            item_path = f"input[{index}]"
            item_type = _string(item.get("type")).strip()

            if item_type in ("", "message"):
                role = Role.ASSISTANT if _string(item.get("role")) == "assistant" else Role.USER
                parts = decode_content(item.get("content"), diagnostics, f"{item_path}.content")
                if not parts:
                    continue
                if role is Role.SYSTEM:
                    if not messages:
                        system_parts.extend(parts)
                        continue
                messages.append(Message(role=role, parts=tuple(parts)))
                continue

            if item_type == "function_call":
                arguments_text = _string(item.get("arguments"))
                _append_assistant_call(messages, Part(
                    kind=PartKind.TOOL_CALL,
                    tool_call_id=_string(item.get("call_id")),
                    tool_name=_string(item.get("name")),
                    arguments_text=arguments_text,
                    arguments=_parse_arguments(
                        arguments_text, diagnostics, f"{item_path}.arguments",
                    ),
                ))
                continue

            if item_type == "custom_tool_call":
                raw_input_value = _string(item.get("input"))
                encoded = json.dumps({"input": raw_input_value}, ensure_ascii=False)
                _append_assistant_call(messages, Part(
                    kind=PartKind.TOOL_CALL,
                    tool_call_id=_string(item.get("call_id")),
                    tool_name=_string(item.get("name")),
                    arguments={"input": raw_input_value},
                    arguments_text=encoded,
                ))
                continue

            if item_type in ("function_call_output", "custom_tool_call_output"):
                call_id = _string(item.get("call_id"))
                content = decode_tool_output(
                    item.get("output"), diagnostics, f"{item_path}.output",
                )
                if call_id in dropped_calls:
                    # 对应调用已被丢弃：结果不能作为 tool_result 留下，
                    # 否则 Chat 与 Anthropic 都会因无法配对而拒绝整条请求。
                    if content:
                        messages.append(Message(role=Role.USER, parts=tuple(content)))
                    diagnostics.append(Diagnostic(
                        code="tool_output_unpaired",
                        message="工具输出应答的调用无法表达，已回放为用户内容",
                        path=item_path,
                    ))
                    continue
                messages.append(Message(role=Role.TOOL, parts=(Part(
                    kind=PartKind.TOOL_RESULT,
                    tool_call_id=call_id,
                    content=tuple(content),
                ),)))
                continue

            if item_type == "reasoning":
                summary_parts = decode_content(
                    item.get("summary"), diagnostics, f"{item_path}.summary",
                )
                encrypted = _string(item.get("encrypted_content"))
                reasoning_text = "".join(
                    part.text for part in summary_parts if part.kind is PartKind.TEXT
                )
                messages.append(Message(role=Role.ASSISTANT, parts=(Part(
                    kind=PartKind.REASONING,
                    text=reasoning_text,
                    data=encrypted,
                    redacted=bool(encrypted),
                ),)))
                continue

            if item_type == "additional_tools":
                extra_tools = decode_tools(item.get("tools"), diagnostics)
                tools.extend(extra_tools)
                continue

            diagnostics.append(Diagnostic(
                code="unsupported_input_item",
                message=f"不支持的 input item 类型: {item_type}",
                path=item_path,
            ))

    request = Request(
        model=_string(body.get("model")),
        stream=bool(body.get("stream")),
        system=tuple(system_parts),
        messages=tuple(messages),
        tools=tuple(tools),
        tool_choice=decode_tool_choice(body.get("tool_choice"), diagnostics),
        parallel_tools=(
            body.get("parallel_tool_calls")
            if isinstance(body.get("parallel_tool_calls"), bool) else None
        ),
        max_tokens=_int_or_none(body.get("max_output_tokens")),
        temperature=_float_or_none(body.get("temperature")),
        top_p=_float_or_none(body.get("top_p")),
        user=_string(body.get("user")),
        metadata={
            str(key): str(value) for key, value in _as_dict(body.get("metadata")).items()
            if value is not None
        },
        response_format=_decode_response_format(body, diagnostics),
        reasoning=decode_reasoning(body),
        extra={key: body[key] for key in PASSTHROUGH_FIELDS if key in body},
    )
    return request, diagnostics


def encode_request(
    request: Request,
    *,
    model: str = "",
    stream: bool | None = None,
) -> tuple[dict[str, Any], list[Diagnostic]]:
    """把 canonical 请求编码为 Responses 请求体。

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
        请求无法用 Responses 格式表达时抛出。
    """
    diagnostics: list[Diagnostic] = []
    target_model = model or request.model
    if not target_model.strip():
        raise ConversionError("missing_model", "必须提供目标模型名")

    items: list[dict[str, Any]] = []
    for message in request.messages:
        role = "assistant" if message.role is Role.ASSISTANT else "user"
        content_blocks: list[dict[str, Any]] = []
        for part in message.parts:
            if part.kind is PartKind.TEXT:
                if part.text:
                    content_blocks.append({
                        "type": "output_text" if role == "assistant" else "input_text",
                        "text": part.text,
                    })
            elif part.kind is PartKind.IMAGE:
                url = part.url or (
                    f"data:{part.media_type};base64,{part.data}" if part.data else ""
                )
                if url:
                    content_blocks.append({"type": "input_image", "image_url": url})
            elif part.kind is PartKind.TOOL_CALL:
                items.append({
                    "type": "function_call",
                    "call_id": part.tool_call_id,
                    "name": part.tool_name,
                    "arguments": (
                        part.arguments_text
                        or json.dumps(part.arguments or {}, ensure_ascii=False)
                    ),
                })
            elif part.kind is PartKind.TOOL_RESULT:
                output_text = "".join(
                    inner.text for inner in part.content if inner.kind is PartKind.TEXT
                )
                items.append({
                    "type": "function_call_output",
                    "call_id": part.tool_call_id,
                    "output": output_text,
                })
            elif part.kind is PartKind.REASONING:
                items.append({
                    "type": "reasoning",
                    "summary": [{"type": "summary_text", "text": part.text}]
                    if part.text else [],
                    **({"encrypted_content": part.data} if part.data else {}),
                })
            elif part.kind is PartKind.REFUSAL:
                if part.text:
                    content_blocks.append({"type": "refusal", "refusal": part.text})
        if content_blocks:
            items.append({"type": "message", "role": role, "content": content_blocks})

    body: dict[str, Any] = {
        "model": target_model,
        "input": items,
    }
    if request.system:
        body["instructions"] = "".join(
            part.text for part in request.system if part.kind is PartKind.TEXT
        )
    if stream if stream is not None else request.stream:
        body["stream"] = True
    if request.max_tokens is not None:
        body["max_output_tokens"] = request.max_tokens
    if request.temperature is not None:
        body["temperature"] = request.temperature
    if request.top_p is not None:
        body["top_p"] = request.top_p
    if request.parallel_tools is not None:
        body["parallel_tool_calls"] = request.parallel_tools

    if request.tools:
        body["tools"] = [
            {
                "type": "function",
                "name": tool.name,
                "description": tool.description,
                "parameters": dict(tool.parameters or {"type": "object", "properties": {}}),
                **({"strict": tool.strict} if tool.strict is not None else {}),
            }
            for tool in request.tools
        ]
    if request.tool_choice is not None:
        choice = request.tool_choice
        if choice.mode is ToolChoiceMode.TOOL and choice.name:
            body["tool_choice"] = {"type": "function", "name": choice.name}
        elif choice.mode in (ToolChoiceMode.AUTO, ToolChoiceMode.NONE, ToolChoiceMode.REQUIRED):
            body["tool_choice"] = choice.mode.value

    if request.response_format is not None:
        fmt = request.response_format
        text_config = dict(body.get("text") or {})
        if fmt.kind is FormatKind.JSON_SCHEMA:
            text_config["format"] = {
                "type": "json_schema",
                "name": fmt.name or "response",
                "schema": dict(fmt.schema or {}),
                **({"strict": fmt.strict} if fmt.strict is not None else {}),
            }
        elif fmt.kind is FormatKind.JSON_OBJECT:
            text_config["format"] = {"type": "json_object"}
        if text_config:
            body["text"] = text_config

    if request.reasoning is not None and request.reasoning.effort:
        body["reasoning"] = {"effort": request.reasoning.effort}

    # 以下参数 Responses 不支持，需明确告知。
    if request.stop:
        diagnostics.append(Diagnostic(
            code="stop_dropped",
            message="Responses 没有 stop 参数，停止序列已丢弃",
            path="stop",
        ))
    if request.seed is not None:
        diagnostics.append(Diagnostic(
            code="seed_dropped",
            message="Responses 没有 seed 参数",
            path="seed",
        ))
    if request.n is not None and request.n > 1:
        raise ConversionError(
            "n_unsupported",
            f"Responses 只返回单个响应，n={request.n} 无法转换",
        )
    if request.cache_breakpoints:
        diagnostics.append(Diagnostic(
            code="cache_control_lost",
            message=(
                f"源请求含 {request.cache_breakpoints} 个 Anthropic cache_control 标记，"
                "Responses 无法表达，缓存提示将失效"
            ),
            path="cache_control",
        ))

    for key, value in request.extra.items():
        if key not in body and key in PASSTHROUGH_FIELDS:
            body[key] = value
    return body, diagnostics


def decode_response(body: Mapping[str, Any]) -> tuple[Response, list[Diagnostic]]:
    """把 Responses 响应体解码为 canonical 表示。"""
    diagnostics: list[Diagnostic] = []
    parts: list[Part] = []
    for index, raw_item in enumerate(_as_list(body.get("output"))):
        item = _as_dict(raw_item)
        item_type = _string(item.get("type")).strip()
        item_path = f"output[{index}]"
        if item_type == "message":
            parts.extend(decode_content(item.get("content"), diagnostics, f"{item_path}.content"))
        elif item_type == "function_call":
            arguments_text = _string(item.get("arguments"))
            parts.append(Part(
                kind=PartKind.TOOL_CALL,
                tool_call_id=_string(item.get("call_id")),
                tool_name=_string(item.get("name")),
                arguments_text=arguments_text,
                arguments=_parse_arguments(arguments_text, diagnostics, f"{item_path}.arguments"),
            ))
        elif item_type == "reasoning":
            summary_parts = decode_content(item.get("summary"), diagnostics, f"{item_path}.summary")
            encrypted = _string(item.get("encrypted_content"))
            parts.append(Part(
                kind=PartKind.REASONING,
                text="".join(p.text for p in summary_parts if p.kind is PartKind.TEXT),
                data=encrypted,
                redacted=bool(encrypted),
            ))

    raw_usage = _as_dict(body.get("usage"))
    usage = Usage(
        input_tokens=_int_or_none(raw_usage.get("input_tokens")) or 0,
        output_tokens=_int_or_none(raw_usage.get("output_tokens")) or 0,
        total_tokens=_int_or_none(raw_usage.get("total_tokens")) or 0,
        cached_tokens=(
            _int_or_none(_as_dict(raw_usage.get("input_tokens_details")).get("cached_tokens")) or 0
        ),
        reasoning_tokens=(
            _int_or_none(_as_dict(raw_usage.get("output_tokens_details")).get("reasoning_tokens")) or 0
        ),
    )
    usage.normalize()

    status = _string(body.get("status")).strip()
    finish = FinishReason.STOP
    if status == "incomplete":
        incomplete = _as_dict(body.get("incomplete_details"))
        if _string(incomplete.get("reason")).strip() == "max_output_tokens":
            finish = FinishReason.LENGTH
    elif status == "failed":
        finish = FinishReason.OTHER
    if any(part.kind is PartKind.TOOL_CALL for part in parts):
        finish = FinishReason.TOOL_USE

    return Response(
        id=_string(body.get("id")),
        model=_string(body.get("model")),
        created=_int_or_none(body.get("created_at")) or 0,
        parts=tuple(parts),
        finish_reason=finish,
        usage=usage,
        status=status or "completed",
    ), diagnostics


def encode_response(response: Response) -> tuple[dict[str, Any], list[Diagnostic]]:
    """把 canonical 响应编码为 Responses 响应体。"""
    diagnostics: list[Diagnostic] = []
    output: list[dict[str, Any]] = []

    content_blocks: list[dict[str, Any]] = []
    for part in response.parts:
        if part.kind is PartKind.TEXT:
            if part.text:
                content_blocks.append({"type": "output_text", "text": part.text})
        elif part.kind is PartKind.TOOL_CALL:
            output.append({
                "type": "function_call",
                "call_id": part.tool_call_id or "call_converted",
                "name": part.tool_name,
                "arguments": (
                    part.arguments_text or json.dumps(part.arguments or {}, ensure_ascii=False)
                ),
            })
        elif part.kind is PartKind.REASONING:
            output.append({
                "type": "reasoning",
                "summary": [{"type": "summary_text", "text": part.text}] if part.text else [],
                **({"encrypted_content": part.data} if part.data else {}),
            })
    if content_blocks:
        output.insert(0, {
            "type": "message",
            "role": "assistant",
            "content": content_blocks,
        })

    status = _FINISH_TO_RESPONSES.get(response.finish_reason, "completed")
    body: dict[str, Any] = {
        "id": response.id or "resp_converted",
        "object": "response",
        "created_at": response.created,
        "model": response.model,
        "status": status,
        "output": output,
    }
    if status == "incomplete":
        body["incomplete_details"] = {"reason": "max_output_tokens"}

    usage = response.usage
    if usage.input_tokens or usage.output_tokens or usage.total_tokens:
        # 与 Chat 同理：Anthropic 的 cache_read 在 Responses 侧也应算作
        # cached_tokens，否则跨协议转换后缓存统计丢失。
        cached = usage.cached_tokens or usage.cache_read_tokens
        body["usage"] = {
            "input_tokens": usage.input_tokens,
            "output_tokens": usage.output_tokens,
            "total_tokens": usage.total_tokens,
            **(
                {"input_tokens_details": {"cached_tokens": cached}}
                if cached else {}
            ),
            **(
                {"output_tokens_details": {"reasoning_tokens": usage.reasoning_tokens}}
                if usage.reasoning_tokens else {}
            ),
        }
    return body, diagnostics


__all__ = [
    "PASSTHROUGH_FIELDS",
    "decode_content",
    "decode_request",
    "decode_response",
    "decode_tool_choice",
    "decode_tool_output",
    "decode_tools",
    "encode_request",
    "encode_response",
]