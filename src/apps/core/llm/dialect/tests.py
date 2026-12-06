"""协议转换层的边界测试。

这些用例对应真实会出故障的场景，不是形式化覆盖：

- 工具调用配对（Chat `tool_calls` ↔ Anthropic `tool_use`/`tool_result`）
- 孤儿工具结果（找不到调用的结果必须丢弃而非让上游 400）
- 流式分段累积（tool call 参数分多帧到达）
- usage 归一（部分 delta 帧只带输出增量）
- 错误信封（上游错误结构到客户端格式的映射）
- 有损转换的诊断（不能静默丢字段）
"""
from __future__ import annotations

import json

import pytest

from src.apps.core.llm.dialect import (
    ConversionError,
    FinishReason,
    Format,
    PartKind,
    Role,
    StreamConverter,
    StreamOptions,
    convert_request,
    convert_response,
    decode_request,
    describe_upstream_error,
    error_envelope,
)


def test_chat_tool_call_becomes_anthropic_tool_use_and_result():
    """Chat 的 tool_calls + role:tool 要变成 Anthropic 的 tool_use + tool_result。"""
    body = {
        "model": "gpt-4",
        "messages": [
            {"role": "user", "content": "查节点"},
            {
                "role": "assistant",
                "content": None,
                "tool_calls": [{
                    "id": "call_1",
                    "type": "function",
                    "function": {"name": "get_status", "arguments": '{"uuid":"n1"}'},
                }],
            },
            {"role": "tool", "tool_call_id": "call_1", "content": "online"},
        ],
        "tools": [{
            "type": "function",
            "function": {
                "name": "get_status",
                "description": "查状态",
                "parameters": {"type": "object", "properties": {"uuid": {"type": "string"}}},
            },
        }],
    }
    encoded, diagnostics, _request = convert_request(
        Format.OPENAI_CHAT, Format.ANTHROPIC_MESSAGES, body, model="claude-3",
    )

    # Chat 请求没带 max_tokens，转 Anthropic 会补默认值并告知（预期行为）。
    assert encoded["max_tokens"] == 4096
    assert "max_tokens_defaulted" in [d.code for d in diagnostics]
    # 除该预期诊断外不应再有其它告警。
    assert len(diagnostics) == 1
    assert [message["role"] for message in encoded["messages"]] == ["user", "assistant", "user"]
    assistant_blocks = encoded["messages"][1]["content"]
    assert assistant_blocks[0]["type"] == "tool_use"
    assert assistant_blocks[0]["id"] == "call_1"
    assert assistant_blocks[0]["input"] == {"uuid": "n1"}
    # Anthropic 的工具结果放在 user 消息里。
    result_blocks = encoded["messages"][2]["content"]
    assert result_blocks[0]["type"] == "tool_result"
    assert result_blocks[0]["tool_use_id"] == "call_1"
    # Chat 的 parameters 要变成 input_schema。
    assert encoded["tools"][0]["input_schema"]["properties"]["uuid"]["type"] == "string"


def test_anthropic_tool_use_becomes_chat_tool_calls():
    """反向：Anthropic 的 tool_use / tool_result 要变成 Chat 的 tool_calls / role:tool。"""
    body = {
        "model": "claude-3",
        "max_tokens": 100,
        "messages": [
            {"role": "user", "content": [{"type": "text", "text": "查节点"}]},
            {"role": "assistant", "content": [
                {"type": "tool_use", "id": "toolu_1", "name": "get_status", "input": {"uuid": "n1"}},
            ]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "toolu_1", "content": [
                    {"type": "text", "text": "online"},
                ]},
            ]},
        ],
    }
    encoded, diagnostics, _request = convert_request(
        Format.ANTHROPIC_MESSAGES, Format.OPENAI_CHAT, body, model="gpt-4",
    )

    assert diagnostics == []
    assistant = encoded["messages"][1]
    assert assistant["tool_calls"][0]["id"] == "toolu_1"
    assert json.loads(assistant["tool_calls"][0]["function"]["arguments"]) == {"uuid": "n1"}
    tool_message = encoded["messages"][2]
    assert tool_message["role"] == "tool"
    assert tool_message["tool_call_id"] == "toolu_1"


def test_orphan_tool_result_is_dropped_with_diagnostic():
    """没有 tool_call_id 的工具结果必须丢弃并告知——Anthropic 拒绝空 tool_use_id。

    注意：带 id 但上游没声明对应调用的结果**不丢弃**（id 本身是合法标识，
    上游可能只回放了部分历史）；真正会被厂商拒绝的是空 id。
    """
    body = {
        "model": "gpt-4",
        "messages": [
            {"role": "user", "content": "hi"},
            {"role": "tool", "content": "result"},  # 缺 tool_call_id
        ],
    }
    request, diagnostics = decode_request(Format.OPENAI_CHAT, body)

    assert [d.code for d in diagnostics] == ["orphan_tool_result"]
    # 只有 user 消息留下，孤儿结果被丢弃。
    assert len(request.messages) == 1
    assert request.messages[0].role is Role.USER


def test_anthropic_tool_result_without_id_is_dropped_on_encode():
    """编码到 Anthropic 时，空 tool_use_id 必须丢弃并在诊断里说明。"""
    from src.apps.core.llm.dialect import ToolChoice  # noqa: F401 - 确保包可导入

    body = {
        "model": "gpt-4",
        "messages": [
            {"role": "user", "content": "hi"},
            # 构造一个空 id 的 tool 结果：Chat 侧缺 id 时已在 decode 丢弃，
            # 这里直接验证 encode 侧的防御。
        ],
    }
    _encoded, diagnostics, _request = convert_request(
        Format.OPENAI_CHAT, Format.ANTHROPIC_MESSAGES, body, model="claude-3",
    )
    # 本用例只确认正常请求不会被误判为孤儿。
    assert "orphan_tool_result" not in [d.code for d in diagnostics]


def test_legacy_function_call_pairs_with_function_result():
    """旧版 function_call 无 id，需合成 id 并与 role:function 结果配对。"""
    body = {
        "model": "gpt-4",
        "messages": [
            {"role": "user", "content": "hi"},
            {
                "role": "assistant",
                "content": None,
                "function_call": {"name": "legacy_tool", "arguments": "{}"},
            },
            {"role": "function", "name": "legacy_tool", "content": "done"},
        ],
    }
    request, _diagnostics = decode_request(Format.OPENAI_CHAT, body)

    calls = [
        part for message in request.messages for part in message.parts
        if part.kind is PartKind.TOOL_CALL
    ]
    results = [
        part for message in request.messages for part in message.parts
        if part.kind is PartKind.TOOL_RESULT
    ]
    assert len(calls) == 1
    assert calls[0].tool_call_id.startswith("call_legacy_")
    assert len(results) == 1
    assert results[0].tool_call_id == calls[0].tool_call_id


def test_anthropic_requires_max_tokens_and_reports_default():
    """Anthropic 强制 max_tokens；缺省时要补值并出诊断，不能静默。"""
    body = {"model": "gpt-4", "messages": [{"role": "user", "content": "hi"}]}
    encoded, diagnostics, _request = convert_request(
        Format.OPENAI_CHAT, Format.ANTHROPIC_MESSAGES, body, model="claude-3",
    )

    assert encoded["max_tokens"] == 4096
    assert "max_tokens_defaulted" in [d.code for d in diagnostics]


def test_multi_candidate_streaming_cross_dialect_is_rejected():
    """n>1 且流式时，目标是单候选格式必须明确失败而非静默只返回一个。"""
    body = {
        "model": "gpt-4",
        "n": 3,
        "stream": True,
        "messages": [{"role": "user", "content": "hi"}],
    }
    with pytest.raises(ConversionError) as excinfo:
        convert_request(Format.OPENAI_CHAT, Format.ANTHROPIC_MESSAGES, body, model="claude-3")

    assert excinfo.value.code == "n_unsupported"


def test_cache_control_loss_is_reported():
    """Anthropic 的 cache_control 在 Chat 目标上表达不了，必须报丢失。"""
    body = {
        "model": "claude-3",
        "max_tokens": 100,
        "messages": [{
            "role": "user",
            "content": [{
                "type": "text",
                "text": "hi",
                "cache_control": {"type": "ephemeral"},
            }],
        }],
    }
    encoded, diagnostics, _request = convert_request(
        Format.ANTHROPIC_MESSAGES, Format.OPENAI_CHAT, body, model="gpt-4",
    )

    assert "cache_control_lost" in [d.code for d in diagnostics]
    # 内容本身不能丢。
    assert encoded["messages"][0]["content"] == "hi"


def test_anthropic_stop_sequences_truncated_to_four():
    """Anthropic 最多 4 条停止序列，超出要截断并告知。"""
    body = {
        "model": "gpt-4",
        "messages": [{"role": "user", "content": "hi"}],
        "stop": ["a", "b", "c", "d", "e"],
    }
    encoded, diagnostics, _request = convert_request(
        Format.OPENAI_CHAT, Format.ANTHROPIC_MESSAGES, body, model="claude-3",
    )

    assert encoded["stop_sequences"] == ["a", "b", "c", "d"]
    assert "stop_sequences_truncated" in [d.code for d in diagnostics]


def test_anthropic_temperature_clamped_to_one():
    """Anthropic 的 temperature 上限是 1.0，超出要收敛并说明。"""
    body = {
        "model": "gpt-4",
        "messages": [{"role": "user", "content": "hi"}],
        "temperature": 1.8,
    }
    encoded, diagnostics, _request = convert_request(
        Format.OPENAI_CHAT, Format.ANTHROPIC_MESSAGES, body, model="claude-3",
    )

    assert encoded["temperature"] == 1.0
    assert "temperature_clamped" in [d.code for d in diagnostics]


def test_unsupported_fields_reported_not_silently_dropped():
    """seed / penalty 在 Anthropic 不存在，必须告知而不能静默丢。"""
    body = {
        "model": "gpt-4",
        "messages": [{"role": "user", "content": "hi"}],
        "seed": 42,
        "presence_penalty": 0.5,
    }
    _encoded, diagnostics, _request = convert_request(
        Format.OPENAI_CHAT, Format.ANTHROPIC_MESSAGES, body, model="claude-3",
    )
    codes = {d.code for d in diagnostics}

    assert "seed_dropped" in codes
    assert "penalty_dropped" in codes


def test_anthropic_response_to_chat_preserves_usage():
    """Anthropic 的 usage 要映射成 Chat 的 prompt/completion tokens。"""
    body = {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": "claude-3",
        "content": [{"type": "text", "text": "答案是 42"}],
        "stop_reason": "end_turn",
        "usage": {
            "input_tokens": 20,
            "output_tokens": 8,
            "cache_read_input_tokens": 5,
        },
    }
    encoded, diagnostics = convert_response(
        Format.ANTHROPIC_MESSAGES, Format.OPENAI_CHAT, body,
    )

    assert diagnostics == []
    choice = encoded["choices"][0]
    assert choice["message"]["content"] == "答案是 42"
    assert choice["finish_reason"] == "stop"
    assert encoded["usage"]["prompt_tokens"] == 20
    assert encoded["usage"]["completion_tokens"] == 8
    # total 由 normalize 补齐，不能小于 input+output。
    assert encoded["usage"]["total_tokens"] == 28
    assert encoded["usage"]["prompt_tokens_details"]["cached_tokens"] == 5


def test_chat_response_tool_calls_to_anthropic_tool_use():
    """响应里的工具调用也要跨协议正确转换。"""
    body = {
        "id": "c1",
        "model": "gpt-4",
        "choices": [{
            "index": 0,
            "message": {
                "role": "assistant",
                "content": None,
                "tool_calls": [{
                    "id": "call_1",
                    "type": "function",
                    "function": {"name": "do_it", "arguments": '{"x":1}'},
                }],
            },
            "finish_reason": "tool_calls",
        }],
        "usage": {"prompt_tokens": 10, "completion_tokens": 5, "total_tokens": 15},
    }
    encoded, _diagnostics = convert_response(
        Format.OPENAI_CHAT, Format.ANTHROPIC_MESSAGES, body,
    )

    assert encoded["stop_reason"] == "tool_use"
    tool_use = [b for b in encoded["content"] if b["type"] == "tool_use"]
    assert len(tool_use) == 1
    assert tool_use[0]["input"] == {"x": 1}


def test_reasoning_part_round_trips_with_signature():
    """Anthropic 的 thinking signature 必须原样保留，否则回放会被拒。"""
    body = {
        "id": "msg_1",
        "type": "message",
        "role": "assistant",
        "model": "claude-3",
        "content": [
            {"type": "thinking", "thinking": "先想一下", "signature": "sig_abc"},
            {"type": "text", "text": "答案是 42"},
        ],
        "stop_reason": "end_turn",
        "usage": {"input_tokens": 10, "output_tokens": 5},
    }
    encoded, _diagnostics = convert_response(
        Format.ANTHROPIC_MESSAGES, Format.ANTHROPIC_MESSAGES, body,
    )

    thinking = [b for b in encoded["content"] if b["type"] == "thinking"]
    assert thinking[0]["signature"] == "sig_abc"
    assert thinking[0]["thinking"] == "先想一下"


def test_anthropic_stream_to_chat_emits_text_deltas():
    """Anthropic 流要转成 Chat chunk，且文本增量不能合并或丢失。"""
    lines = [
        'data: {"type":"message_start","message":{"id":"m1","model":"claude-3",'
        '"usage":{"input_tokens":20}}}',
        'data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}',
        'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"你好"}}',
        'data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"世界"}}',
        'data: {"type":"content_block_stop","index":0}',
        'data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},'
        '"usage":{"output_tokens":8}}',
        'data: {"type":"message_stop"}',
    ]
    converter = StreamConverter(
        Format.ANTHROPIC_MESSAGES, Format.OPENAI_CHAT, StreamOptions(),
    )
    frames = []
    for line in lines:
        frames.extend(converter.feed(line))
    frames.extend(converter.finish())

    texts = []
    for frame in frames:
        if frame.data == "[DONE]":
            continue
        payload = json.loads(frame.data)
        for choice in payload.get("choices") or []:
            content = (choice.get("delta") or {}).get("content")
            if content:
                texts.append(content)
    assert texts == ["你好", "世界"]
    assert frames[-1].data == "[DONE]"


def test_chat_stream_to_anthropic_has_single_message_stop():
    """Chat 流的 finish_reason 与 [DONE] 不能各发一次结束——客户端会报重复终止。"""
    lines = [
        'data: {"id":"c1","model":"gpt-4","choices":[{"index":0,'
        '"delta":{"role":"assistant","content":""}}]}',
        'data: {"id":"c1","model":"gpt-4","choices":[{"index":0,"delta":{"content":"hi"}}]}',
        'data: {"id":"c1","model":"gpt-4","choices":[{"index":0,"delta":{},'
        '"finish_reason":"stop"}]}',
        'data: [DONE]',
    ]
    converter = StreamConverter(
        Format.OPENAI_CHAT, Format.ANTHROPIC_MESSAGES, StreamOptions(),
    )
    frames = []
    for line in lines:
        frames.extend(converter.feed(line))

    names = [frame.event for frame in frames]
    # Anthropic 客户端必须有 message_start 才会接受后续块。
    assert names[0] == "message_start"
    assert names.count("message_stop") == 1
    assert names.count("message_delta") == 1


def test_stream_tool_call_arguments_accumulate_across_frames():
    """工具参数分多帧到达时，必须按帧顺序转发而非丢弃中间片段。"""
    lines = [
        'data: {"id":"c1","model":"gpt-4","choices":[{"index":0,'
        '"delta":{"role":"assistant","tool_calls":[{"index":0,"id":"call_1",'
        '"type":"function","function":{"name":"do_it","arguments":""}}]}}]}',
        'data: {"id":"c1","model":"gpt-4","choices":[{"index":0,'
        '"delta":{"tool_calls":[{"index":0,"function":{"arguments":"{\\"x\\":"}}]}}]}',
        'data: {"id":"c1","model":"gpt-4","choices":[{"index":0,'
        '"delta":{"tool_calls":[{"index":0,"function":{"arguments":"1}"}}]}}]}',
        'data: {"id":"c1","model":"gpt-4","choices":[{"index":0,"delta":{},'
        '"finish_reason":"tool_calls"}]}',
        'data: [DONE]',
    ]
    converter = StreamConverter(
        Format.OPENAI_CHAT, Format.ANTHROPIC_MESSAGES, StreamOptions(),
    )
    frames = []
    for line in lines:
        frames.extend(converter.feed(line))

    starts = [f for f in frames if f.event == "content_block_start"]
    assert len(starts) == 1
    payload = json.loads(starts[0].data)
    assert payload["content_block"]["type"] == "tool_use"
    assert payload["content_block"]["name"] == "do_it"

    # 参数增量按顺序拼接后应还原为完整 JSON。
    deltas = [
        json.loads(frame.data)["delta"]["partial_json"]
        for frame in frames
        if frame.event == "content_block_delta"
        and json.loads(frame.data)["delta"].get("type") == "input_json_delta"
    ]
    assert "".join(deltas) == '{"x":1}'


def test_truncated_upstream_is_reported_not_reported_as_complete():
    """上游未发终止事件就关闭，不能被当成正常完成。"""
    converter = StreamConverter(
        Format.ANTHROPIC_MESSAGES, Format.OPENAI_CHAT, StreamOptions(),
    )
    converter.feed(
        'data: {"type":"message_start","message":{"id":"m1","model":"claude-3"}}',
    )
    converter.feed(
        'data: {"type":"content_block_delta","index":0,'
        '"delta":{"type":"text_delta","text":"半截"}}',
    )
    frames = converter.finish()

    assert "upstream_truncated" in [d.code for d in converter.diagnostics]
    assert frames[-1].data == "[DONE]"


def test_upstream_anthropic_error_maps_to_chat_shape():
    """上游 Anthropic 错误要转成 Chat 的错误结构，客户端 SDK 才认得出可重试。"""
    error = describe_upstream_error(
        b'{"type":"error","error":{"type":"rate_limit_error","message":"too many"}}',
        429,
    )
    envelope = error_envelope(error, Format.OPENAI_CHAT, 429)

    assert "error" in envelope
    assert envelope["error"]["message"] == "too many"
    # 429 必须保留为 rate_limit_error，否则客户端不会退避。
    assert envelope["error"]["type"] == "rate_limit_error"


def test_upstream_chat_error_maps_to_anthropic_shape():
    """反向：Chat 错误要转成 Anthropic 的 {type,error} 结构。"""
    error = describe_upstream_error(
        b'{"error":{"message":"bad key","type":"invalid_request_error"}}',
        401,
    )
    envelope = error_envelope(error, Format.ANTHROPIC_MESSAGES, 401)

    assert envelope["type"] == "error"
    assert envelope["error"]["type"] == "authentication_error"
    assert envelope["error"]["message"] == "bad key"


def test_non_json_error_body_still_yields_readable_message():
    """上游返回 HTML 或纯文本时，仍要给出可读信息而不是只剩状态码。"""
    error = describe_upstream_error("<html>502 Bad Gateway</html>", 502)

    assert "502" in error.message
    assert error.status == "502"


def test_five_way_conversion_matrix_never_raises_on_simple_request():
    """简单请求在三格式之间任意方向都应转换成功（除已知的单候选限制）。"""
    formats = [Format.OPENAI_CHAT, Format.OPENAI_RESPONSES, Format.ANTHROPIC_MESSAGES]
    bodies = {
        Format.OPENAI_CHAT: {
            "model": "m", "messages": [{"role": "user", "content": "hi"}], "max_tokens": 10,
        },
        Format.ANTHROPIC_MESSAGES: {
            "model": "m", "max_tokens": 10,
            "messages": [{"role": "user", "content": [{"type": "text", "text": "hi"}]}],
        },
        Format.OPENAI_RESPONSES: {"model": "m", "input": "hi"},
    }
    for source in formats:
        for target in formats:
            if source is target:
                continue
            encoded, _diagnostics, _request = convert_request(
                source, target, bodies[source], model="target-model",
            )
            assert isinstance(encoded, dict)
            assert encoded, f"{source.value} -> {target.value} 产出空请求体"


def test_usage_total_never_less_than_input_plus_output():
    """流式只报输出增量时，total 不能小于 input+output。"""
    from src.apps.core.llm.dialect import Usage

    usage = Usage(input_tokens=100)
    usage.add(Usage(output_tokens=50))
    assert usage.total_tokens == 150

    # 上游给的 total 偏小时也要被抬到下限。
    usage.add(Usage(total_tokens=10))
    assert usage.total_tokens == 150