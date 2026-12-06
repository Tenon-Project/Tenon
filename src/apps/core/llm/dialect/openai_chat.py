"""OpenAI Chat Completions 与 canonical 表示互转。

参照 llama-swap `pkg/dialect/internal/codec/decode_request.go:105` 与
`encode_request.go` 的 Chat 部分。保留的关键边界处理：

- **legacy `function_call`**：旧格式无 id，需合成并按 name 与后续
  `role:function` 结果配对。
- **孤儿 tool result**：找不到对应调用的结果必须丢弃并出 Diagnostic
  ——Anthropic 拒绝空 `tool_use_id`，静默保留会让整条请求 400。
- **reasoning 顺序**：`reasoning_content` 必须排在可见回答之前。
- **首条 system**：归入 `request.system`；后续 system 保留原位。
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

#: 目标格式能理解就直传的 Chat 方言字段。
PASSTHROUGH_FIELDS = (
    "logit_bias",
    "logprobs",
    "top_logprobs",
    "prompt_cache_key",
    "prompt_cache_retention",
    "store",
    "service_tier",
    "truncation",
    "safety_identifier",
)

#: canonical 结束原因 → Chat `finish_reason`。
_FINISH_TO_CHAT = {
    FinishReason.STOP: "stop",
    FinishReason.LENGTH: "length",
    FinishReason.TOOL_USE: "tool_calls",
    FinishReason.CONTENT_FILTER: "content_filter",
    FinishReason.STOP_SEQUENCE: "stop",
    FinishReason.OTHER: "stop",
}

#: Chat `finish_reason` → canonical。
_CHAT_TO_FINISH = {
    "stop": FinishReason.STOP,
    "length": FinishReason.LENGTH,
    "tool_calls": FinishReason.TOOL_USE,
    "function_call": FinishReason.TOOL_USE,
    "content_filter": FinishReason.CONTENT_FILTER,
}


def normalize_role(role: str) -> Role:
    """把 Chat 的 role 归一成 canonical 角色。

    Parameters
    ----------
    role:
        原始 role 字符串。

    Returns
    -------
    Role
        canonical 角色；无法识别时按 user 处理（与 llama-swap 一致）。
    """
    normalized = str(role or "").strip().lower()
    if normalized in ("system", "developer"):
        return Role.SYSTEM
    if normalized == "assistant":
        return Role.ASSISTANT
    if normalized in ("tool", "function"):
        return Role.TOOL
    return Role.USER


def _as_dict(value: Any) -> dict[str, Any]:
    """安全转 dict；非 dict 返回空。"""
    return dict(value) if isinstance(value, Mapping) else {}


def _as_list(value: Any) -> list[Any]:
    """安全转 list；非 list 返回空。"""
    return list(value) if isinstance(value, (list, tuple)) else []


def _string(value: Any) -> str:
    """安全转字符串；None 返回空。"""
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


def _parse_arguments(
    raw: str,
    diagnostics: list[Diagnostic],
    path: str,
) -> Mapping[str, Any] | None:
    """解析工具参数字符串。

    Parameters
    ----------
    raw:
        JSON 字符串；空串返回 None。
    diagnostics:
        解析失败时追加说明（不抛错，因流式过程中参数可能不完整）。
    path:
        字段路径，用于定位问题。

    Returns
    -------
    Mapping[str, Any] | None
        解析结果；失败时 None。
    """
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
    """解析 Chat 的 message content（字符串或块数组）。

    Parameters
    ----------
    content:
        字符串、块数组或 None。
    diagnostics:
        无法表达的块追加说明。
    path:
        字段路径。

    Returns
    -------
    list[Part]
        解析出的片段列表。
    """
    if content is None:
        return []
    if isinstance(content, str):
        return [Part.text_part(content)] if content else []
    if not isinstance(content, (list, tuple)):
        diagnostics.append(Diagnostic(
            code="invalid_content",
            message="content 不是字符串或数组，已忽略",
            path=path,
        ))
        return []

    parts: list[Part] = []
    for index, item in enumerate(content):
        if isinstance(item, str):
            if item:
                parts.append(Part.text_part(item))
            continue
        block = _as_dict(item)
        block_type = _string(block.get("type")).strip()
        if block_type in ("text", "input_text", "output_text"):
            text = _string(block.get("text"))
            if text:
                parts.append(Part.text_part(text))
            continue
        if block_type in ("image_url", "input_image"):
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
        diagnostics.append(Diagnostic(
            code="unsupported_content_part",
            message=f"不支持的 content 块类型: {block_type or '(空)'}",
            path=f"{path}[{index}]",
        ))
    return parts


def decode_tools(raw: Any, diagnostics: list[Diagnostic]) -> list[Tool]:
    """解析 Chat 的 tools 数组。

    Parameters
    ----------
    raw:
        tools 数组。
    diagnostics:
        无法解析的条目追加说明。

    Returns
    -------
    list[Tool]
        规范化工具列表。
    """
    tools: list[Tool] = []
    for index, item in enumerate(_as_list(raw)):
        block = _as_dict(item)
        if _string(block.get("type")).strip() != "function":
            diagnostics.append(Diagnostic(
                code="unsupported_tool_type",
                message=f"暂不支持的工具类型: {_string(block.get('type'))}",
                path=f"tools[{index}]",
            ))
            continue
        function = _as_dict(block.get("function"))
        name = _string(function.get("name")).strip()
        if not name:
            diagnostics.append(Diagnostic(
                code="invalid_tool",
                message="工具缺少 name，已忽略",
                path=f"tools[{index}]",
            ))
            continue
        parameters = function.get("parameters")
        tools.append(Tool(
            name=name,
            description=_string(function.get("description")),
            parameters=dict(parameters) if isinstance(parameters, Mapping) else None,
            strict=function.get("strict") if isinstance(function.get("strict"), bool) else None,
        ))
    return tools


def decode_tool_choice(raw: Any, diagnostics: list[Diagnostic]) -> ToolChoice | None:
    """解析 Chat 的 tool_choice。

    Parameters
    ----------
    raw:
        字符串形式（auto/none/required）或对象形式（指定函数）。
    diagnostics:
        无法表达的策略追加说明。

    Returns
    -------
    ToolChoice | None
        规范化策略。
    """
    if raw is None:
        return None
    if isinstance(raw, str):
        mode = {
            "auto": ToolChoiceMode.AUTO,
            "none": ToolChoiceMode.NONE,
            "required": ToolChoiceMode.REQUIRED,
            "any": ToolChoiceMode.REQUIRED,
        }.get(raw.strip().lower())
        if mode is None:
            diagnostics.append(Diagnostic(
                code="unsupported_tool_choice",
                message=f"无法识别的 tool_choice: {raw}",
                path="tool_choice",
            ))
            return None
        return ToolChoice(mode=mode)
    block = _as_dict(raw)
    function = _as_dict(block.get("function"))
    name = _string(function.get("name")).strip()
    if name:
        return ToolChoice(mode=ToolChoiceMode.TOOL, name=name)
    diagnostics.append(Diagnostic(
        code="unsupported_tool_choice",
        message="tool_choice 对象缺少函数名，已按 auto 处理",
        path="tool_choice",
    ))
    return ToolChoice(mode=ToolChoiceMode.AUTO)


def decode_response_format(raw: Any, diagnostics: list[Diagnostic]) -> ResponseFormat | None:
    """解析 Chat 的 response_format。

    Parameters
    ----------
    raw:
        response_format 对象。
    diagnostics:
        无法表达的格式追加说明。

    Returns
    -------
    ResponseFormat | None
        规范化格式。
    """
    if raw is None:
        return None
    block = _as_dict(raw)
    kind = _string(block.get("type")).strip()
    if kind == "json_object":
        return ResponseFormat(kind=FormatKind.JSON_OBJECT)
    if kind == "json_schema":
        schema_block = _as_dict(block.get("json_schema"))
        schema = schema_block.get("schema")
        return ResponseFormat(
            kind=FormatKind.JSON_SCHEMA,
            name=_string(schema_block.get("name")),
            description=_string(schema_block.get("description")),
            schema=dict(schema) if isinstance(schema, Mapping) else None,
            strict=schema_block.get("strict") if isinstance(schema_block.get("strict"), bool) else None,
        )
    if kind == "text":
        return ResponseFormat(kind=FormatKind.TEXT)
    diagnostics.append(Diagnostic(
        code="unsupported_response_format",
        message=f"无法识别的 response_format: {kind or '(空)'}",
        path="response_format",
    ))
    return None


def decode_reasoning(raw: Any, diagnostics: list[Diagnostic]) -> ReasoningConfig | None:
    """解析 Chat 的推理参数。

    Parameters
    ----------
    raw:
        请求体里的 reasoning_effort 或 reasoning 对象。
    diagnostics:
        无法表达的字段追加说明。

    Returns
    -------
    ReasoningConfig | None
        规范化推理配置。
    """
    if raw is None:
        return None
    if isinstance(raw, str):
        effort = raw.strip()
        return ReasoningConfig(effort=effort) if effort else None
    block = _as_dict(raw)
    effort = _string(block.get("effort")).strip()
    if effort:
        return ReasoningConfig(effort=effort)
    diagnostics.append(Diagnostic(
        code="unsupported_reasoning",
        message="reasoning 对象缺少 effort，已忽略",
        path="reasoning",
    ))
    return None


def decode_request(body: Mapping[str, Any]) -> tuple[Request, list[Diagnostic]]:
    """把 Chat 请求体解码为 canonical 表示。

    Parameters
    ----------
    body:
        已解析的请求 JSON。

    Returns
    -------
    tuple[Request, list[Diagnostic]]
        规范化请求与转换诊断。

    Raises
    ------
    ConversionError
        请求结构无法解析时抛出。
    """
    if not isinstance(body, Mapping):
        raise ConversionError("invalid_request", "请求体必须是 JSON 对象")

    diagnostics: list[Diagnostic] = []
    max_tokens = _int_or_none(body.get("max_completion_tokens"))
    if max_tokens is None:
        max_tokens = _int_or_none(body.get("max_tokens"))

    extra = {
        key: body[key] for key in PASSTHROUGH_FIELDS if key in body
    }

    system_parts: list[Part] = []
    messages: list[Message] = []
    #: legacy `function_call` 合成的 id，按工具名入队，供后续结果配对。
    legacy_call_ids: dict[str, list[str]] = {}
    legacy_counter = 0

    for index, raw_message in enumerate(_as_list(body.get("messages"))):
        if not isinstance(raw_message, Mapping):
            diagnostics.append(Diagnostic(
                code="invalid_message",
                message="message 不是对象，已丢弃",
                path=f"messages[{index}]",
            ))
            continue
        message = dict(raw_message)
        role = normalize_role(_string(message.get("role")))
        parts = decode_content(
            message.get("content"), diagnostics, f"messages[{index}].content",
        )

        # 新版 assistant 工具调用。
        for call_index, raw_call in enumerate(_as_list(message.get("tool_calls"))):
            if not isinstance(raw_call, Mapping):
                diagnostics.append(Diagnostic(
                    code="invalid_tool_call",
                    message="tool call 不是对象，已丢弃",
                    path=f"messages[{index}].tool_calls[{call_index}]",
                ))
                continue
            call = dict(raw_call)
            function = _as_dict(call.get("function"))
            arguments_text = _string(function.get("arguments"))
            parts.append(Part(
                kind=PartKind.TOOL_CALL,
                tool_call_id=_string(call.get("id")),
                tool_name=_string(function.get("name")),
                arguments_text=arguments_text,
                arguments=_parse_arguments(
                    arguments_text, diagnostics,
                    f"messages[{index}].tool_calls[{call_index}].function.arguments",
                ),
            ))

        # 旧版单个 function_call：无 id 时合成，供 role:function 结果配对。
        legacy_function = message.get("function_call")
        if isinstance(legacy_function, Mapping):
            function = dict(legacy_function)
            call_id = _string(function.get("id")) or _string(message.get("function_call_id"))
            if not call_id:
                legacy_counter += 1
                call_id = f"call_legacy_{legacy_counter}"
            name = _string(function.get("name"))
            legacy_call_ids.setdefault(name, []).append(call_id)
            arguments_text = _string(function.get("arguments"))
            parts.append(Part(
                kind=PartKind.TOOL_CALL,
                tool_call_id=call_id,
                tool_name=name,
                arguments_text=arguments_text,
                arguments=_parse_arguments(
                    arguments_text, diagnostics, f"messages[{index}].function_call.arguments",
                ),
            ))

        # reasoning 必须排在可见回答之前。
        reasoning_text = _string(message.get("reasoning_content"))
        if reasoning_text:
            parts.insert(0, Part.reasoning(reasoning_text))
        refusal_text = _string(message.get("refusal"))
        if refusal_text:
            parts.append(Part(kind=PartKind.REFUSAL, text=refusal_text))

        if role is Role.TOOL:
            call_id = _string(message.get("tool_call_id"))
            name = _string(message.get("name"))
            if not call_id and name:
                pending = legacy_call_ids.get(name) or []
                if pending:
                    call_id = pending.pop(0)
            if not call_id:
                # 孤儿结果无法对应任何调用：Anthropic 拒绝空 tool_use_id，
                # 保留会让整条请求 400，因此丢弃并说明原因。
                diagnostics.append(Diagnostic(
                    code="orphan_tool_result",
                    message="工具结果找不到对应的调用，已丢弃",
                    path=f"messages[{index}]",
                ))
                continue
            parts = [Part(
                kind=PartKind.TOOL_RESULT,
                tool_call_id=call_id,
                tool_name=name,
                content=tuple(parts),
            )]

        if role is Role.SYSTEM:
            if not messages:
                system_parts.extend(parts)
                continue
            messages.append(Message(role=Role.SYSTEM, parts=tuple(parts)))
            continue

        if not parts and role is not Role.ASSISTANT:
            if role is Role.TOOL:
                parts = [Part(
                    kind=PartKind.TOOL_RESULT,
                    tool_call_id=_string(message.get("tool_call_id")),
                )]
            else:
                continue

        messages.append(Message(
            role=role,
            parts=tuple(parts),
            name=_string(message.get("name")),
        ))

    request = Request(
        model=_string(body.get("model")),
        stream=bool(body.get("stream")),
        system=tuple(system_parts),
        messages=tuple(messages),
        tools=tuple(decode_tools(body.get("tools"), diagnostics)),
        tool_choice=decode_tool_choice(body.get("tool_choice"), diagnostics),
        parallel_tools=(
            body.get("parallel_tool_calls")
            if isinstance(body.get("parallel_tool_calls"), bool) else None
        ),
        max_tokens=max_tokens,
        temperature=_float_or_none(body.get("temperature")),
        top_p=_float_or_none(body.get("top_p")),
        stop=tuple(
            item for item in (
                [body["stop"]] if isinstance(body.get("stop"), str)
                else _as_list(body.get("stop"))
            ) if isinstance(item, str) and item
        ),
        n=_int_or_none(body.get("n")),
        seed=_int_or_none(body.get("seed")),
        presence_penalty=_float_or_none(body.get("presence_penalty")),
        frequency_penalty=_float_or_none(body.get("frequency_penalty")),
        user=_string(body.get("user")),
        metadata={
            str(key): str(value) for key, value in _as_dict(body.get("metadata")).items()
            if value is not None
        },
        response_format=decode_response_format(body.get("response_format"), diagnostics),
        reasoning=decode_reasoning(
            body.get("reasoning") if "reasoning" in body else body.get("reasoning_effort"),
            diagnostics,
        ),
        extra=extra,
    )
    return request, diagnostics


def encode_content(parts: tuple[Part, ...]) -> str | list[dict[str, Any]]:
    """把 canonical 片段编码为 Chat content。

    纯文本时用字符串形式（兼容性最好），含多媒体时用块数组。

    Parameters
    ----------
    parts:
        待编码片段。

    Returns
    -------
    str | list[dict[str, Any]]
        Chat content。
    """
    visible = [part for part in parts if part.kind in (PartKind.TEXT, PartKind.IMAGE)]
    if not visible:
        return ""
    if all(part.kind is PartKind.TEXT for part in visible):
        return "".join(part.text for part in visible)
    blocks: list[dict[str, Any]] = []
    for part in visible:
        if part.kind is PartKind.TEXT:
            blocks.append({"type": "text", "text": part.text})
        elif part.kind is PartKind.IMAGE:
            url = part.url or (f"data:{part.media_type};base64,{part.data}" if part.data else "")
            if url:
                blocks.append({"type": "image_url", "image_url": {"url": url}})
    return blocks


def encode_request(
    request: Request,
    *,
    model: str = "",
    stream: bool | None = None,
) -> tuple[dict[str, Any], list[Diagnostic]]:
    """把 canonical 请求编码为 Chat 请求体。

    Parameters
    ----------
    request:
        规范化请求。
    model:
        写入请求体的目标模型名；为空时用 `request.model`。
    stream:
        是否流式；None 时沿用 `request.stream`。

    Returns
    -------
    tuple[dict[str, Any], list[Diagnostic]]
        Chat 请求体与转换诊断。

    Raises
    ------
    ConversionError
        请求无法用 Chat 格式表达时抛出。
    """
    diagnostics: list[Diagnostic] = []
    if request.n is not None and request.n > 1 and (stream if stream is not None else request.stream):
        raise ConversionError(
            "n_unsupported",
            "跨协议流式只支持单个候选，请改为逐候选分别请求",
        )

    messages: list[dict[str, Any]] = []
    if request.system:
        messages.append({
            "role": "system",
            "content": encode_content(request.system),
        })

    for message in request.messages:
        if message.role is Role.TOOL:
            for part in message.parts:
                if part.kind is not PartKind.TOOL_RESULT:
                    continue
                messages.append({
                    "role": "tool",
                    "tool_call_id": part.tool_call_id,
                    "content": encode_content(part.content),
                })
            continue

        # Anthropic 把 tool_result 放在 role:"user" 消息里；Chat 要求它是
        # 独立的 role:"tool" 消息。这里把 user 消息里的结果片段拆出去，
        # 剩下的文本类片段仍按 user 发。
        if message.role is Role.USER:
            tool_results = [p for p in message.parts if p.kind is PartKind.TOOL_RESULT]
            if tool_results:
                for part in tool_results:
                    messages.append({
                        "role": "tool",
                        "tool_call_id": part.tool_call_id,
                        "content": encode_content(part.content),
                    })
                remainder = tuple(
                    p for p in message.parts if p.kind is not PartKind.TOOL_RESULT
                )
                if remainder:
                    messages.append({
                        "role": "user",
                        "content": encode_content(remainder),
                    })
                continue
        if message.role is Role.SYSTEM:
            messages.append({
                "role": "system",
                "content": encode_content(message.parts),
            })
            continue

        entry: dict[str, Any] = {
            "role": "assistant" if message.role is Role.ASSISTANT else "user",
            "content": encode_content(message.parts),
        }
        calls = [part for part in message.parts if part.kind is PartKind.TOOL_CALL]
        if calls:
            entry["tool_calls"] = [
                {
                    "id": part.tool_call_id,
                    "type": "function",
                    "function": {
                        "name": part.tool_name,
                        "arguments": (
                            part.arguments_text
                            or json.dumps(part.arguments or {}, ensure_ascii=False)
                        ),
                    },
                }
                for part in calls
            ]
        reasoning = [part.text for part in message.parts if part.kind is PartKind.REASONING]
        if reasoning:
            entry["reasoning_content"] = "".join(reasoning)
        refusals = [part.text for part in message.parts if part.kind is PartKind.REFUSAL]
        if refusals:
            entry["refusal"] = "".join(refusals)
        if message.name:
            entry["name"] = message.name
        messages.append(entry)

    body: dict[str, Any] = {
        "model": model or request.model,
        "messages": messages,
    }
    if stream if stream is not None else request.stream:
        body["stream"] = True
    if request.max_tokens is not None:
        body["max_tokens"] = request.max_tokens
    if request.temperature is not None:
        body["temperature"] = request.temperature
    if request.top_p is not None:
        body["top_p"] = request.top_p
    if request.n is not None:
        body["n"] = request.n
    if request.seed is not None:
        body["seed"] = request.seed
    if request.presence_penalty is not None:
        body["presence_penalty"] = request.presence_penalty
    if request.frequency_penalty is not None:
        body["frequency_penalty"] = request.frequency_penalty
    if request.stop:
        body["stop"] = list(request.stop)
    if request.parallel_tools is not None:
        body["parallel_tool_calls"] = request.parallel_tools
    if request.user:
        body["user"] = request.user
    if request.metadata:
        body["metadata"] = dict(request.metadata)

    if request.tools:
        body["tools"] = [
            {
                "type": "function",
                "function": {
                    "name": tool.name,
                    "description": tool.description,
                    "parameters": dict(tool.parameters or {"type": "object", "properties": {}}),
                    **({"strict": tool.strict} if tool.strict is not None else {}),
                },
            }
            for tool in request.tools
        ]
    if request.tool_choice is not None:
        choice = request.tool_choice
        if choice.mode is ToolChoiceMode.TOOL and choice.name:
            body["tool_choice"] = {"type": "function", "function": {"name": choice.name}}
        elif choice.mode in (ToolChoiceMode.AUTO, ToolChoiceMode.NONE, ToolChoiceMode.REQUIRED):
            body["tool_choice"] = choice.mode.value

    if request.response_format is not None:
        fmt = request.response_format
        if fmt.kind is FormatKind.JSON_OBJECT:
            body["response_format"] = {"type": "json_object"}
        elif fmt.kind is FormatKind.JSON_SCHEMA:
            body["response_format"] = {
                "type": "json_schema",
                "json_schema": {
                    "name": fmt.name or "response",
                    "schema": dict(fmt.schema or {}),
                    **({"description": fmt.description} if fmt.description else {}),
                    **({"strict": fmt.strict} if fmt.strict is not None else {}),
                },
            }
        else:
            body["response_format"] = {"type": "text"}

    if request.reasoning is not None and request.reasoning.effort:
        body["reasoning_effort"] = request.reasoning.effort

    if request.cache_breakpoints:
        # Chat 协议没有 cache_control 概念，必须明确告知而不是静默丢弃。
        diagnostics.append(Diagnostic(
            code="cache_control_lost",
            message=(
                f"源请求含 {request.cache_breakpoints} 个 Anthropic cache_control 标记，"
                "Chat 协议无法表达，缓存提示将失效"
            ),
            path="cache_control",
        ))

    for key, value in request.extra.items():
        if key not in body and key in PASSTHROUGH_FIELDS:
            body[key] = value
    return body, diagnostics


def decode_response(body: Mapping[str, Any]) -> tuple[Response, list[Diagnostic]]:
    """把 Chat 响应体解码为 canonical 表示。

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
    choices = _as_list(body.get("choices"))
    if not choices:
        return Response(
            id=_string(body.get("id")),
            model=_string(body.get("model")),
            created=_int_or_none(body.get("created")) or 0,
            status="failed",
        ), diagnostics

    choice = _as_dict(choices[0])
    message = _as_dict(choice.get("message"))
    parts = decode_content(message.get("content"), diagnostics, "choices[0].message.content")
    for call_index, raw_call in enumerate(_as_list(message.get("tool_calls"))):
        call = _as_dict(raw_call)
        function = _as_dict(call.get("function"))
        arguments_text = _string(function.get("arguments"))
        parts.append(Part(
            kind=PartKind.TOOL_CALL,
            tool_call_id=_string(call.get("id")),
            tool_name=_string(function.get("name")),
            arguments_text=arguments_text,
            arguments=_parse_arguments(
                arguments_text, diagnostics,
                f"choices[0].message.tool_calls[{call_index}].function.arguments",
            ),
        ))
    reasoning_text = _string(message.get("reasoning_content"))
    if reasoning_text:
        parts.insert(0, Part.reasoning(reasoning_text))
    refusal_text = _string(message.get("refusal"))
    if refusal_text:
        parts.append(Part(kind=PartKind.REFUSAL, text=refusal_text))

    raw_usage = _as_dict(body.get("usage"))
    usage = Usage(
        input_tokens=_int_or_none(raw_usage.get("prompt_tokens")) or 0,
        output_tokens=_int_or_none(raw_usage.get("completion_tokens")) or 0,
        total_tokens=_int_or_none(raw_usage.get("total_tokens")) or 0,
        cached_tokens=(
            _int_or_none(_as_dict(raw_usage.get("prompt_tokens_details")).get("cached_tokens")) or 0
        ),
        reasoning_tokens=(
            _int_or_none(_as_dict(raw_usage.get("completion_tokens_details")).get("reasoning_tokens")) or 0
        ),
    )
    usage.normalize()

    return Response(
        id=_string(body.get("id")),
        model=_string(body.get("model")),
        created=_int_or_none(body.get("created")) or 0,
        parts=tuple(parts),
        finish_reason=_CHAT_TO_FINISH.get(
            _string(choice.get("finish_reason")).strip(), FinishReason.STOP,
        ),
        usage=usage,
    ), diagnostics


def encode_response(response: Response) -> tuple[dict[str, Any], list[Diagnostic]]:
    """把 canonical 响应编码为 Chat 响应体。

    Parameters
    ----------
    response:
        规范化响应。

    Returns
    -------
    tuple[dict[str, Any], list[Diagnostic]]
        Chat 响应体与诊断。
    """
    diagnostics: list[Diagnostic] = []
    message: dict[str, Any] = {"role": "assistant"}
    message["content"] = encode_content(response.parts)
    calls = [part for part in response.parts if part.kind is PartKind.TOOL_CALL]
    if calls:
        message["tool_calls"] = [
            {
                "id": part.tool_call_id,
                "type": "function",
                "function": {
                    "name": part.tool_name,
                    "arguments": (
                        part.arguments_text
                        or json.dumps(part.arguments or {}, ensure_ascii=False)
                    ),
                },
            }
            for part in calls
        ]
    reasoning = [part.text for part in response.parts if part.kind is PartKind.REASONING]
    if reasoning:
        message["reasoning_content"] = "".join(reasoning)

    body: dict[str, Any] = {
        "id": response.id or "chatcmpl-converted",
        "object": "chat.completion",
        "created": response.created,
        "model": response.model,
        "choices": [{
            "index": 0,
            "message": message,
            "finish_reason": _FINISH_TO_CHAT.get(response.finish_reason, "stop"),
        }],
    }
    usage = response.usage
    if usage.input_tokens or usage.output_tokens or usage.total_tokens:
        # Chat 只有一个 cached 字段，而 canonical 区分了「OpenAI 缓存命中」
        # 与「Anthropic 缓存读取」两种语义。转成 Chat 时二者都算缓存命中，
        # 否则 Anthropic 上游的缓存统计会在客户端凭空消失。
        cached = usage.cached_tokens or usage.cache_read_tokens
        body["usage"] = {
            "prompt_tokens": usage.input_tokens,
            "completion_tokens": usage.output_tokens,
            "total_tokens": usage.total_tokens,
            **(
                {"prompt_tokens_details": {"cached_tokens": cached}}
                if cached else {}
            ),
            **(
                {"completion_tokens_details": {"reasoning_tokens": usage.reasoning_tokens}}
                if usage.reasoning_tokens else {}
            ),
        }
    return body, diagnostics


__all__ = [
    "PASSTHROUGH_FIELDS",
    "decode_content",
    "decode_reasoning",
    "decode_request",
    "decode_response",
    "decode_response_format",
    "decode_tool_choice",
    "decode_tools",
    "encode_content",
    "encode_request",
    "encode_response",
    "normalize_role",
]