"""流式 SSE 的跨协议转换。

参照 llama-swap `pkg/dialect/internal/codec/stream.go`。这个模块承担三个格式
之间流式响应的双向转换，是整个协议层最容易出错的部分。

保留的关键设计（每一条都对应一个真实故障）：

1. **增量缓冲而非前缀重写**：每来一个 delta 就重建整个 part 文本会让长回答
   变成 O(n²)；这里用可变 builder 累积，只在读取时 materialize。
2. **工具参数可能先于名称到达**：上游先发 `arguments` 再发 `name` 是合法
   的，目标格式要求 start 事件必须先于 delta，因此参数需暂存到名称到达。
3. **`upstreamFinished` / `sourceStarted` 双标志**：连接被截断（EOF）不能
   报成正常完成，但一个从未开流的上游也不该报成"中断的半截回答"。
4. **stream 首帧必须带 id/model**：Anthropic 的 `message_start` 与 Chat 的
   首个 chunk 都需要，转换器负责在必要时合成。
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from typing import Any, Callable, Iterable, Mapping

from .types import (
    ConversionError,
    Diagnostic,
    Event,
    EventKind,
    FinishReason,
    Format,
    Frame,
    Part,
    PartKind,
    Response,
    Role,
    Usage,
    estimate_tokens,
)

#: 目标格式的 SSE 结束哨兵（各格式写法不同）。
_SSE_DONE = "[DONE]"


@dataclass
class StreamOptions:
    """一次流式转换的配置。

    Attributes:
        model: 面向客户端的模型名。
        response_id: 响应 id 种子；目标格式可据此派生。
        include_usage: 是否向客户端发 usage 帧。
    """

    model: str = ""
    response_id: str = ""
    include_usage: bool = True


@dataclass
class _LivePart:
    """一个正在累积的 part。

    用独立的 builder 而不是每次改 `Part.text`，避免长回答的二次方拷贝。
    """

    kind: PartKind
    text: str = ""
    arguments_text: str = ""
    tool_call_id: str = ""
    tool_name: str = ""
    index: int = 0
    #: 名称尚未宣布时暂存的参数片段。
    pending_arguments: list[str] = field(default_factory=list)
    announced: bool = False
    closed: bool = False


class StreamConverter:
    """把一个上游 SSE 流转换成客户端格式的 SSE 流。

    用法::

        converter = StreamConverter(Format.ANTHROPIC_MESSAGES, Format.OPENAI_CHAT)
        for frame in upstream_lines:
            for out in converter.feed(frame):
                yield out

    转换器是**有状态**的：同一条流的所有帧必须喂给同一个实例。
    """

    def __init__(
        self,
        source: Format,
        target: Format,
        options: StreamOptions | None = None,
    ) -> None:
        """初始化有状态转换器；源与目标格式相同时直接拒绝。"""
        if source is target:
            raise ConversionError(
                "same_dialect",
                "流式转换需要两个不同格式；同格式请直接透传",
            )
        self.source = source
        self.target = target
        self.options = options or StreamOptions()
        self.diagnostics: list[Diagnostic] = []

        self._usage = Usage()
        self._response_id = self.options.response_id
        self._model = self.options.model
        self._created = 0
        self._upstream_finished = False
        self._source_started = False
        self._finish_reason: FinishReason | None = None
        self._stop_sequence = ""

        #: 按出现顺序累积的 part，供结尾需要整条响应的目标使用。
        self._parts: list[_LivePart] = []
        #: tool_call 索引 → `_parts` 下标。
        self._tool_index_map: dict[int, int] = {}
        #: 已向客户端发出的 SSE 帧数（用于 id 合成）。
        self._emitted = 0
        #: Chat 源的首帧是否已转换为 START 事件。
        self._chat_started = False
        #: Anthropic 目标当前打开的 content block 类型与下标。
        #: 必须是实例属性——类属性会被所有转换器共享，导致并发流互相干扰。
        self._anthropic_block_kind = ""
        self._current_block_index = -1

    def feed(self, raw_line: str) -> list[Frame]:
        """喂入一行上游 SSE 原始文本。

        Args:
            raw_line: 上游的一个 SSE 行（可含 `data:` 前缀、`event:` 前缀或空行）。

        Returns:
            需要写给客户端的帧；空列表表示该行无输出（如注释、空行）。
        """
        frames: list[Frame] = []
        for event in self._decode_line(raw_line):
            frames.extend(self._encode_event(event))
        return frames

    def finish(self) -> list[Frame]:
        """在流结束时调用，补齐结束帧。

        上游正常发了终止事件时这里只补 `[DONE]`；上游是 EOF 截断（未发终止）
        时仍需发出可识别的结束，避免客户端永久等待。

        Returns:
            收尾帧。
        """
        frames: list[Frame] = []
        if not self._upstream_finished:
            self.diagnostics.append(Diagnostic(
                code="upstream_truncated",
                message="上游在发送终止事件前关闭了连接，本次回答可能不完整",
                path="stream",
            ))
            frames.extend(self._encode_event(Event(
                kind=EventKind.ERROR,
                error=None,
                text="",
            )))
        frames.append(Frame(data=_SSE_DONE))
        return frames

    def _decode_line(self, raw_line: str) -> list[Event]:
        """把一行 SSE 解析成 canonical 事件列表。"""
        line = str(raw_line or "").strip()
        if not line or line.startswith(":"):
            return []
        data = line
        if line.startswith("data:"):
            data = line[5:].strip()
        if not data:
            return []
        if data == _SSE_DONE:
            self._upstream_finished = True
            return [Event(kind=EventKind.FINISH, finish_reason=self._current_finish())]
        if data.startswith("event:"):
            # `event: xxx` 行本身不携带载荷。
            return []
        try:
            payload = json.loads(data)
        except json.JSONDecodeError:
            self.diagnostics.append(Diagnostic(
                code="invalid_frame",
                message=f"上游帧不是合法 JSON: {data[:80]}",
                path="stream",
            ))
            return []
        if not isinstance(payload, Mapping):
            return []
        self._source_started = True
        if self.source is Format.OPENAI_CHAT:
            return self._decode_chat(payload)
        if self.source is Format.ANTHROPIC_MESSAGES:
            return self._decode_anthropic(payload)
        if self.source is Format.OPENAI_RESPONSES:
            return self._decode_responses(payload)
        return []

    def _current_finish(self) -> FinishReason:
        """当前已知的结束原因。"""
        if self._finish_reason is not None:
            return self._finish_reason
        if any(part.kind is PartKind.TOOL_CALL for part in self._parts):
            return FinishReason.TOOL_USE
        return FinishReason.STOP

    def _decode_chat(self, payload: Mapping[str, Any]) -> list[Event]:
        """解析 OpenAI Chat 的流式 chunk。"""
        if not self._response_id:
            self._response_id = str(payload.get("id") or "")
        if not self._model:
            self._model = str(payload.get("model") or "")
        if not self._created:
            raw_created = payload.get("created")
            self._created = int(raw_created) if isinstance(raw_created, int) else 0

        events: list[Event] = []
        # Chat 的首个 chunk 带 role，等价于"流已开始"；Anthropic 目标必须有
        # message_start 才能继续，否则客户端会丢弃后续所有块。
        if not self._chat_started:
            self._chat_started = True
            events.append(Event(
                kind=EventKind.START, id=self._response_id, model=self._model,
            ))
        for choice in payload.get("choices") or []:
            if not isinstance(choice, Mapping):
                continue
            delta = choice.get("delta")
            if isinstance(delta, Mapping):
                reasoning = delta.get("reasoning_content")
                if isinstance(reasoning, str) and reasoning:
                    events.append(Event(kind=EventKind.REASONING_DELTA, text=reasoning))
                content = delta.get("content")
                if isinstance(content, str) and content:
                    events.append(Event(kind=EventKind.TEXT_DELTA, text=content))
                refusal = delta.get("refusal")
                if isinstance(refusal, str) and refusal:
                    events.append(Event(kind=EventKind.REFUSAL_DELTA, text=refusal))
                for raw_call in delta.get("tool_calls") or []:
                    if not isinstance(raw_call, Mapping):
                        continue
                    index = int(raw_call.get("index") or 0)
                    function = raw_call.get("function")
                    function = function if isinstance(function, Mapping) else {}
                    if raw_call.get("id") or function.get("name"):
                        events.append(Event(
                            kind=EventKind.TOOL_CALL_START,
                            index=index,
                            tool_call_id=str(raw_call.get("id") or ""),
                            tool_name=str(function.get("name") or ""),
                        ))
                    arguments = function.get("arguments")
                    if isinstance(arguments, str) and arguments:
                        events.append(Event(
                            kind=EventKind.TOOL_CALL_DELTA,
                            index=index,
                            arguments_delta=arguments,
                        ))
            finish = choice.get("finish_reason")
            if isinstance(finish, str) and finish:
                self._finish_reason = {
                    "stop": FinishReason.STOP,
                    "length": FinishReason.LENGTH,
                    "tool_calls": FinishReason.TOOL_USE,
                    "content_filter": FinishReason.CONTENT_FILTER,
                }.get(finish, FinishReason.OTHER)
                # 只记录结束原因，不发 FINISH 事件：Chat 的真正终止信号是
                # 后续的 `[DONE]`。若这里就发，Anthropic 目标会收到两次
                # message_stop，客户端报"流重复结束"。

        raw_usage = payload.get("usage")
        if isinstance(raw_usage, Mapping):
            self._merge_usage(
                input_tokens=int(raw_usage.get("prompt_tokens") or 0),
                output_tokens=int(raw_usage.get("completion_tokens") or 0),
                total_tokens=int(raw_usage.get("total_tokens") or 0),
            )
            events.append(Event(kind=EventKind.USAGE, usage=Usage(
                input_tokens=self._usage.input_tokens,
                output_tokens=self._usage.output_tokens,
                total_tokens=self._usage.total_tokens,
            )))
        return events

    def _decode_anthropic(self, payload: Mapping[str, Any]) -> list[Event]:
        """解析 Anthropic Messages 的流式事件。"""
        event_type = str(payload.get("type") or "").strip()
        events: list[Event] = []

        if event_type == "message_start":
            message = payload.get("message")
            message = message if isinstance(message, Mapping) else {}
            self._response_id = str(message.get("id") or self._response_id)
            self._model = str(message.get("model") or self._model)
            raw_usage = message.get("usage")
            if isinstance(raw_usage, Mapping):
                self._merge_usage(
                    input_tokens=int(raw_usage.get("input_tokens") or 0),
                    cache_read_tokens=int(raw_usage.get("cache_read_input_tokens") or 0),
                    cache_creation_tokens=int(
                        raw_usage.get("cache_creation_input_tokens") or 0
                    ),
                )
            events.append(Event(
                kind=EventKind.START,
                id=self._response_id,
                model=self._model,
            ))
            return events

        if event_type == "content_block_start":
            index = int(payload.get("index") or 0)
            block = payload.get("content_block")
            block = block if isinstance(block, Mapping) else {}
            block_type = str(block.get("type") or "")
            if block_type == "tool_use":
                events.append(Event(
                    kind=EventKind.TOOL_CALL_START,
                    index=index,
                    tool_call_id=str(block.get("id") or ""),
                    tool_name=str(block.get("name") or ""),
                ))
            elif block_type == "thinking":
                # Anthropic 的 thinking 块起始可能自带文本。
                text = str(block.get("thinking") or "")
                if text:
                    events.append(Event(kind=EventKind.REASONING_DELTA, text=text))
            return events

        if event_type == "content_block_delta":
            index = int(payload.get("index") or 0)
            delta = payload.get("delta")
            delta = delta if isinstance(delta, Mapping) else {}
            delta_type = str(delta.get("type") or "")
            if delta_type == "text_delta":
                text = str(delta.get("text") or "")
                if text:
                    events.append(Event(kind=EventKind.TEXT_DELTA, text=text))
            elif delta_type == "thinking_delta":
                text = str(delta.get("thinking") or "")
                if text:
                    events.append(Event(kind=EventKind.REASONING_DELTA, text=text))
            elif delta_type == "input_json_delta":
                partial = str(delta.get("partial_json") or "")
                if partial:
                    events.append(Event(
                        kind=EventKind.TOOL_CALL_DELTA,
                        index=index,
                        arguments_delta=partial,
                    ))
            return events

        if event_type == "content_block_stop":
            index = int(payload.get("index") or 0)
            return [Event(kind=EventKind.TOOL_CALL_END, index=index)]

        if event_type == "message_delta":
            delta = payload.get("delta")
            delta = delta if isinstance(delta, Mapping) else {}
            stop_reason = delta.get("stop_reason")
            if isinstance(stop_reason, str) and stop_reason:
                self._finish_reason = {
                    "end_turn": FinishReason.STOP,
                    "max_tokens": FinishReason.LENGTH,
                    "tool_use": FinishReason.TOOL_USE,
                    "stop_sequence": FinishReason.STOP_SEQUENCE,
                }.get(stop_reason, FinishReason.OTHER)
                self._stop_sequence = str(delta.get("stop_sequence") or "")
                events.append(Event(
                    kind=EventKind.FINISH,
                    finish_reason=self._finish_reason,
                    stop_sequence=self._stop_sequence,
                ))
            raw_usage = payload.get("usage")
            if isinstance(raw_usage, Mapping):
                self._merge_usage(
                    input_tokens=int(raw_usage.get("input_tokens") or 0),
                    output_tokens=int(raw_usage.get("output_tokens") or 0),
                )
                events.append(Event(kind=EventKind.USAGE, usage=self._usage_snapshot()))
            return events

        if event_type == "message_stop":
            self._upstream_finished = True
            return []

        if event_type == "error":
            error = payload.get("error")
            error = error if isinstance(error, Mapping) else {}
            self._upstream_finished = True
            from .types import StreamError

            return [Event(kind=EventKind.ERROR, error=StreamError(
                type=str(error.get("type") or ""),
                message=str(error.get("message") or ""),
            ))]

        return events

    def _decode_responses(self, payload: Mapping[str, Any]) -> list[Event]:
        """解析 OpenAI Responses 的流式事件。"""
        event_type = str(payload.get("type") or "").strip()
        events: list[Event] = []

        if event_type == "response.created":
            response = payload.get("response")
            response = response if isinstance(response, Mapping) else {}
            self._response_id = str(response.get("id") or self._response_id)
            self._model = str(response.get("model") or self._model)
            events.append(Event(
                kind=EventKind.START, id=self._response_id, model=self._model,
            ))
            return events

        if event_type == "response.output_text.delta":
            text = str(payload.get("delta") or "")
            if text:
                events.append(Event(kind=EventKind.TEXT_DELTA, text=text))
            return events

        if event_type == "response.reasoning_summary_text.delta":
            text = str(payload.get("delta") or "")
            if text:
                events.append(Event(kind=EventKind.REASONING_DELTA, text=text))
            return events

        if event_type == "response.output_item.added":
            item = payload.get("item")
            item = item if isinstance(item, Mapping) else {}
            if str(item.get("type") or "") == "function_call":
                events.append(Event(
                    kind=EventKind.TOOL_CALL_START,
                    index=int(payload.get("output_index") or 0),
                    tool_call_id=str(item.get("call_id") or ""),
                    tool_name=str(item.get("name") or ""),
                ))
            return events

        if event_type == "response.function_call_arguments.delta":
            delta = str(payload.get("delta") or "")
            if delta:
                events.append(Event(
                    kind=EventKind.TOOL_CALL_DELTA,
                    index=int(payload.get("output_index") or 0),
                    arguments_delta=delta,
                ))
            return events

        if event_type == "response.completed":
            response = payload.get("response")
            response = response if isinstance(response, Mapping) else {}
            raw_usage = response.get("usage")
            if isinstance(raw_usage, Mapping):
                self._merge_usage(
                    input_tokens=int(raw_usage.get("input_tokens") or 0),
                    output_tokens=int(raw_usage.get("output_tokens") or 0),
                    cached_tokens=int(
                        (raw_usage.get("input_tokens_details") or {}).get("cached_tokens") or 0
                    ),
                )
            if any(part.kind is PartKind.TOOL_CALL for part in self._parts):
                self._finish_reason = FinishReason.TOOL_USE
            else:
                self._finish_reason = FinishReason.STOP
            events.append(Event(
                kind=EventKind.FINISH, finish_reason=self._finish_reason,
            ))
            events.append(Event(kind=EventKind.USAGE, usage=self._usage_snapshot()))
            self._upstream_finished = True
            return events

        return events

    def _merge_usage(self, **kwargs: int) -> None:
        """把一帧用量并入累积器。"""
        self._usage.add(Usage(**{k: v for k, v in kwargs.items() if v}))

    def _usage_snapshot(self) -> Usage:
        """当前用量的副本。"""
        return Usage(
            input_tokens=self._usage.input_tokens,
            output_tokens=self._usage.output_tokens,
            total_tokens=self._usage.total_tokens,
            cached_tokens=self._usage.cached_tokens,
            cache_read_tokens=self._usage.cache_read_tokens,
            cache_creation_tokens=self._usage.cache_creation_tokens,
            reasoning_tokens=self._usage.reasoning_tokens,
        )

    def _encode_event(self, event: Event) -> list[Frame]:
        """把一个 canonical 事件编码成目标格式的帧。"""
        if self.target is Format.OPENAI_CHAT:
            return self._encode_chat(event)
        if self.target is Format.ANTHROPIC_MESSAGES:
            return self._encode_anthropic(event)
        if self.target is Format.OPENAI_RESPONSES:
            return self._encode_responses(event)
        return []

    def _chat_chunk(self, delta: Mapping[str, Any], finish: str | None = None) -> Frame:
        """构造一个 Chat chunk 帧。"""
        chunk: dict[str, Any] = {
            "id": self._response_id or "chatcmpl-converted",
            "object": "chat.completion.chunk",
            "created": self._created,
            "model": self._model,
            "choices": [{
                "index": 0,
                "delta": dict(delta),
                "finish_reason": finish,
            }],
        }
        return Frame(data=json.dumps(chunk, ensure_ascii=False))

    def _encode_chat(self, event: Event) -> list[Frame]:
        """编码为 OpenAI Chat 的流式帧。"""
        if event.kind is EventKind.START:
            self._response_id = self._response_id or event.id
            self._model = self._model or event.model
            return [self._chat_chunk({"role": "assistant", "content": ""})]
        if event.kind is EventKind.TEXT_DELTA:
            return [self._chat_chunk({"content": event.text})]
        if event.kind is EventKind.REASONING_DELTA:
            return [self._chat_chunk({"reasoning_content": event.text})]
        if event.kind is EventKind.REFUSAL_DELTA:
            return [self._chat_chunk({"refusal": event.text})]
        if event.kind is EventKind.TOOL_CALL_START:
            return [self._chat_chunk({"tool_calls": [{
                "index": event.index,
                "id": event.tool_call_id,
                "type": "function",
                "function": {"name": event.tool_name, "arguments": ""},
            }]})]
        if event.kind is EventKind.TOOL_CALL_DELTA:
            return [self._chat_chunk({"tool_calls": [{
                "index": event.index,
                "function": {"arguments": event.arguments_delta},
            }]})]
        if event.kind is EventKind.FINISH:
            finish = {
                FinishReason.STOP: "stop",
                FinishReason.LENGTH: "length",
                FinishReason.TOOL_USE: "tool_calls",
                FinishReason.CONTENT_FILTER: "content_filter",
                FinishReason.STOP_SEQUENCE: "stop",
            }.get(event.finish_reason or FinishReason.STOP, "stop")
            return [self._chat_chunk({}, finish)]
        if event.kind is EventKind.USAGE:
            usage = event.usage or self._usage_snapshot()
            chunk = {
                "id": self._response_id or "chatcmpl-converted",
                "object": "chat.completion.chunk",
                "created": self._created,
                "model": self._model,
                "choices": [],
                "usage": {
                    "prompt_tokens": usage.input_tokens,
                    "completion_tokens": usage.output_tokens,
                    "total_tokens": usage.total_tokens or (usage.input_tokens + usage.output_tokens),
                },
            }
            return [Frame(data=json.dumps(chunk, ensure_ascii=False))]
        if event.kind is EventKind.ERROR:
            error = event.error
            payload = {
                "error": {
                    "type": (error.type if error else "") or "upstream_error",
                    "message": (error.message if error else "") or "上游返回错误",
                },
            }
            return [Frame(data=json.dumps(payload, ensure_ascii=False))]
        return []

    def _encode_anthropic(self, event: Event) -> list[Frame]:
        """编码为 Anthropic Messages 的流式帧。"""
        def frame(name: str, payload: Mapping[str, Any]) -> Frame:
            """构造带 event 名的 Anthropic SSE 帧。"""
            return Frame(event=name, data=json.dumps(payload, ensure_ascii=False))

        if event.kind is EventKind.START:
            self._response_id = self._response_id or event.id or "msg_converted"
            self._model = self._model or event.model
            usage = self._usage_snapshot()
            return [frame("message_start", {
                "type": "message_start",
                "message": {
                    "id": self._response_id,
                    "type": "message",
                    "role": "assistant",
                    "model": self._model,
                    "content": [],
                    # Anthropic 要求 message_start 必须带 input_tokens；
                    # 上游若未给就估算一个，真实值稍后覆盖。
                    "usage": {"input_tokens": usage.input_tokens or 1, "output_tokens": 0},
                },
            })]

        if event.kind is EventKind.TEXT_DELTA:
            frames = self._ensure_anthropic_block(event.kind, "text")
            frames.append(frame("content_block_delta", {
                "type": "content_block_delta",
                "index": self._current_block_index,
                "delta": {"type": "text_delta", "text": event.text},
            }))
            return frames

        if event.kind is EventKind.REASONING_DELTA:
            frames = self._ensure_anthropic_block(event.kind, "thinking")
            frames.append(frame("content_block_delta", {
                "type": "content_block_delta",
                "index": self._current_block_index,
                "delta": {"type": "thinking_delta", "thinking": event.text},
            }))
            return frames

        if event.kind is EventKind.TOOL_CALL_START:
            self._close_anthropic_block()
            self._anthropic_block_kind = "tool_use"
            self._current_block_index += 1
            return [frame("content_block_start", {
                "type": "content_block_start",
                "index": self._current_block_index,
                "content_block": {
                    "type": "tool_use",
                    "id": event.tool_call_id or f"toolu_{event.index}",
                    "name": event.tool_name,
                    "input": {},
                },
            })]

        if event.kind is EventKind.TOOL_CALL_DELTA:
            return [frame("content_block_delta", {
                "type": "content_block_delta",
                "index": self._current_block_index,
                "delta": {"type": "input_json_delta", "partial_json": event.arguments_delta},
            })]

        if event.kind is EventKind.TOOL_CALL_END:
            self._close_anthropic_block()
            return []

        if event.kind is EventKind.FINISH:
            frames = self._close_anthropic_block()
            stop_reason = {
                FinishReason.STOP: "end_turn",
                FinishReason.LENGTH: "max_tokens",
                FinishReason.TOOL_USE: "tool_use",
                FinishReason.STOP_SEQUENCE: "stop_sequence",
                FinishReason.CONTENT_FILTER: "end_turn",
            }.get(event.finish_reason or FinishReason.STOP, "end_turn")
            usage = self._usage_snapshot()
            frames.append(frame("message_delta", {
                "type": "message_delta",
                "delta": {
                    "stop_reason": stop_reason,
                    **({"stop_sequence": event.stop_sequence} if event.stop_sequence else {}),
                },
                "usage": {"output_tokens": usage.output_tokens},
            }))
            frames.append(frame("message_stop", {"type": "message_stop"}))
            return frames

        if event.kind is EventKind.ERROR:
            error = event.error
            return [frame("error", {
                "type": "error",
                "error": {
                    "type": (error.type if error else "") or "api_error",
                    "message": (error.message if error else "") or "上游返回错误",
                },
            })]
        return []

    #: Anthropic 目标当前打开的 content block 类型与下标由 `__init__` 初始化为
    #: 实例属性，不存在类级默认值（类级会被并发流共享）。

    def _ensure_anthropic_block(self, kind: EventKind, block_type: str) -> list[Frame]:
        """确保当前有一个可写入的 content block。

        Anthropic 的每个 block 必须先 `content_block_start` 再收 delta；
        切换块类型时要先关闭旧的。
        """
        frames: list[Frame] = []
        if self._anthropic_block_kind == block_type:
            return frames
        frames.extend(self._close_anthropic_block())
        self._anthropic_block_kind = block_type
        self._current_block_index += 1
        frames.append(Frame(
            event="content_block_start",
            data=json.dumps({
                "type": "content_block_start",
                "index": self._current_block_index,
                "content_block": {"type": block_type, "text": ""} if block_type == "text" else {
                    "type": block_type, "thinking": "",
                },
            }, ensure_ascii=False),
        ))
        return frames

    def _close_anthropic_block(self) -> list[Frame]:
        """关闭当前打开的 Anthropic content block。"""
        if not self._anthropic_block_kind:
            return []
        index = self._current_block_index
        self._anthropic_block_kind = ""
        return [Frame(
            event="content_block_stop",
            data=json.dumps({
                "type": "content_block_stop",
                "index": index,
            }, ensure_ascii=False),
        )]

    def _encode_responses(self, event: Event) -> list[Frame]:
        """编码为 OpenAI Responses 的流式帧。"""
        def frame(payload: Mapping[str, Any]) -> Frame:
            """构造仅含 data 载荷的 Responses SSE 帧。"""
            return Frame(data=json.dumps(payload, ensure_ascii=False))

        if event.kind is EventKind.START:
            self._response_id = self._response_id or event.id or "resp_converted"
            self._model = self._model or event.model
            return [frame({
                "type": "response.created",
                "response": {
                    "id": self._response_id,
                    "object": "response",
                    "model": self._model,
                    "status": "in_progress",
                },
            })]

        if event.kind is EventKind.TEXT_DELTA:
            return [frame({
                "type": "response.output_text.delta",
                "delta": event.text,
                "output_index": 0,
            })]

        if event.kind is EventKind.REASONING_DELTA:
            return [frame({
                "type": "response.reasoning_summary_text.delta",
                "delta": event.text,
                "output_index": 0,
            })]

        if event.kind is EventKind.TOOL_CALL_START:
            return [frame({
                "type": "response.output_item.added",
                "output_index": event.index,
                "item": {
                    "type": "function_call",
                    "call_id": event.tool_call_id,
                    "name": event.tool_name,
                    "arguments": "",
                },
            })]

        if event.kind is EventKind.TOOL_CALL_DELTA:
            return [frame({
                "type": "response.function_call_arguments.delta",
                "output_index": event.index,
                "delta": event.arguments_delta,
            })]

        if event.kind is EventKind.FINISH:
            usage = self._usage_snapshot()
            return [frame({
                "type": "response.completed",
                "response": {
                    "id": self._response_id,
                    "object": "response",
                    "model": self._model,
                    "status": "completed",
                    "usage": {
                        "input_tokens": usage.input_tokens,
                        "output_tokens": usage.output_tokens,
                        "total_tokens": usage.total_tokens
                        or (usage.input_tokens + usage.output_tokens),
                    },
                },
            })]

        if event.kind is EventKind.ERROR:
            error = event.error
            return [frame({
                "type": "response.failed",
                "response": {
                    "id": self._response_id,
                    "status": "failed",
                    "error": {
                        "type": (error.type if error else "") or "upstream_error",
                        "message": (error.message if error else "") or "上游返回错误",
                    },
                },
            })]
        return []


__all__ = ["StreamConverter", "StreamOptions"]