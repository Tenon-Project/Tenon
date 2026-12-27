"""协议转换的 canonical（规范化）中间表示。

设计参照 llama-swap 的 `pkg/dialect/internal/core/types.go`，但做了两处收敛：

1. **只支持三种格式**：OpenAI Chat Completions、OpenAI Responses、
   Anthropic Messages。Gemini 系列本项目用不到，不实现。
2. **用 frozen dataclass 而非可变 struct**：转换过程不应改写输入，
   canonical 对象一经构造即不可变，减少跨协议转换时的隐式耦合。

核心思路：任何格式都先 decode 成本层的统一表示，再从统一表示 encode 成
目标格式。这样 N 种格式只需 2N 个转换器，而不是 N² 个。
"""
from __future__ import annotations

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Mapping, Sequence


class Format(str, Enum):
    """支持的 wire format。"""

    OPENAI_CHAT = "openai_chat"
    OPENAI_RESPONSES = "openai_responses"
    ANTHROPIC_MESSAGES = "anthropic_messages"


class Role(str, Enum):
    """规范化会话角色。"""

    SYSTEM = "system"
    USER = "user"
    ASSISTANT = "assistant"
    TOOL = "tool"


class PartKind(str, Enum):
    """内容片段类型。"""

    TEXT = "text"
    IMAGE = "image"
    TOOL_CALL = "tool_call"
    TOOL_RESULT = "tool_result"
    REASONING = "reasoning"
    REFUSAL = "refusal"


class ToolChoiceMode(str, Enum):
    """工具选择策略。"""

    AUTO = "auto"
    NONE = "none"
    REQUIRED = "required"
    TOOL = "tool"


class FormatKind(str, Enum):
    """结构化输出模式。"""

    TEXT = "text"
    JSON_OBJECT = "json_object"
    JSON_SCHEMA = "json_schema"


class FinishReason(str, Enum):
    """规范化结束原因。"""

    STOP = "stop"
    LENGTH = "length"
    TOOL_USE = "tool_use"
    CONTENT_FILTER = "content_filter"
    STOP_SEQUENCE = "stop_sequence"
    OTHER = "other"


@dataclass(frozen=True)
class Diagnostic:
    """一次「有损但成功」的转换说明。

    与 `ConversionError` 的区别是根本性的：
    - Diagnostic：目标格式表达不了某个字段，但请求仍然可以发出去。
      必须上报，否则用户会在不知情的情况下丢掉缓存、推理参数等能力。
    - ConversionError：请求根本无法用目标格式表达（如 `n>1` 到只能
      返回单个候选的格式），必须失败。
    """

    code: str
    message: str
    path: str = ""

    def render(self) -> str:
        """给日志与 API 响应用的单行描述。"""
        if self.path:
            return f"{self.code}: {self.message} ({self.path})"
        return f"{self.code}: {self.message}"


class ConversionError(Exception):
    """请求无法用目标格式表达。"""

    def __init__(self, code: str, message: str) -> None:
        """记录错误码与消息并拼接异常文本。"""
        self.code = code
        self.message = message
        super().__init__(f"{code}: {message}" if code else message)


@dataclass(frozen=True)
class Part:
    """一个内容片段。

    媒体字段：`data` 承载 inline base64，`url` 承载远程地址。转换层
    **从不主动下载远程媒体**——目标格式无法原生表达 URL 时给出 Diagnostic，
    而不是偷偷抓取。
    """

    kind: PartKind
    text: str = ""
    media_type: str = ""
    data: str = ""
    url: str = ""
    filename: str = ""
    #: 工具调用标识与名称。
    tool_call_id: str = ""
    tool_name: str = ""
    #: 工具参数：已解析为 dict，或流式过程中的未完成 JSON 文本。
    arguments: Mapping[str, Any] | None = None
    arguments_text: str = ""
    #: 工具结果是否为错误。
    is_error: bool = False
    #: 工具结果的内容块。
    content: tuple["Part", ...] = ()
    #: Anthropic thinking signature，回放时必须原样带回。
    signature: str = ""
    #: 不透明加密推理（Anthropic redacted_thinking），必须原样回放。
    redacted: bool = False

    @staticmethod
    def text_part(text: str) -> "Part":
        """构造文本片段。"""
        return Part(kind=PartKind.TEXT, text=text)

    @staticmethod
    def reasoning(text: str, signature: str = "") -> "Part":
        """构造推理片段。"""
        return Part(kind=PartKind.REASONING, text=text, signature=signature)


@dataclass(frozen=True)
class Message:
    """一轮会话。

    来自不同源格式的片段可能混在一条消息里（例如 Anthropic 的一条 user
    消息里既有工具结果又有文本），编码器负责按目标格式重新分组。
    """

    role: Role
    parts: tuple[Part, ...] = ()
    name: str = ""


@dataclass(frozen=True)
class Tool:
    """一个可调用的函数。"""

    name: str
    description: str = ""
    parameters: Mapping[str, Any] | None = None
    strict: bool | None = None


@dataclass(frozen=True)
class ToolChoice:
    """工具选择策略。"""

    mode: ToolChoiceMode = ToolChoiceMode.AUTO
    name: str = ""
    disable_parallel: bool | None = None


@dataclass(frozen=True)
class ResponseFormat:
    """结构化输出契约。"""

    kind: FormatKind = FormatKind.TEXT
    name: str = ""
    description: str = ""
    schema: Mapping[str, Any] | None = None
    strict: bool | None = None


@dataclass(frozen=True)
class ReasoningConfig:
    """推理控制参数。

    三家厂商的语义不同，这里保留原文而不是互相折算：
    `effort` 是 OpenAI 风格档位，`budget_tokens` 是 Anthropic 的思考预算。
    强行折算会产生用户没要求的成本。
    """

    effort: str = ""
    budget_tokens: int | None = None
    enabled: bool | None = None


@dataclass(frozen=True)
class Request:
    """规范化请求。"""

    model: str = ""
    stream: bool = False
    system: tuple[Part, ...] = ()
    messages: tuple[Message, ...] = ()
    tools: tuple[Tool, ...] = ()
    tool_choice: ToolChoice | None = None
    parallel_tools: bool | None = None
    max_tokens: int | None = None
    temperature: float | None = None
    top_p: float | None = None
    stop: tuple[str, ...] = ()
    n: int | None = None
    seed: int | None = None
    presence_penalty: float | None = None
    frequency_penalty: float | None = None
    user: str = ""
    metadata: Mapping[str, str] = field(default_factory=dict)
    response_format: ResponseFormat | None = None
    reasoning: ReasoningConfig | None = None
    #: 源请求里的 Anthropic cache_control 标记数；非 Anthropic 目标需报丢失。
    cache_breakpoints: int = 0
    #: 目标格式能理解就透传的方言专有字段。
    extra: Mapping[str, Any] = field(default_factory=dict)


@dataclass
class Usage:
    """规范化 token 记账。

    流式累积规则见 `add()`：非零覆盖，且 `total` 不得小于 input+output
    ——部分 delta 帧只带输出增量，直接累加会让 total 偏小。
    """

    input_tokens: int = 0
    output_tokens: int = 0
    total_tokens: int = 0
    cached_tokens: int = 0
    cache_read_tokens: int = 0
    cache_creation_tokens: int = 0
    reasoning_tokens: int = 0

    def normalize(self) -> None:
        """补全缺省的总量。"""
        if self.total_tokens == 0 and (self.input_tokens or self.output_tokens):
            self.total_tokens = self.input_tokens + self.output_tokens

    def add(self, other: "Usage") -> None:
        """合并一帧（通常是累计值）用量。

        Parameters
        ----------
        other:
            后续帧上报的用量；非零字段覆盖当前值。
        """
        if other.input_tokens:
            self.input_tokens = other.input_tokens
        if other.output_tokens:
            self.output_tokens = other.output_tokens
        if other.total_tokens:
            self.total_tokens = other.total_tokens
        if other.cached_tokens:
            self.cached_tokens = other.cached_tokens
        if other.cache_read_tokens:
            self.cache_read_tokens = other.cache_read_tokens
        if other.cache_creation_tokens:
            self.cache_creation_tokens = other.cache_creation_tokens
        if other.reasoning_tokens:
            self.reasoning_tokens = other.reasoning_tokens
        floor = self.input_tokens + self.output_tokens
        if self.total_tokens < floor:
            self.total_tokens = floor


@dataclass(frozen=True)
class StreamError:
    """流中或整体响应的错误载荷。"""

    type: str = ""
    code: str = ""
    message: str = ""
    status: str = ""
    details: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class Response:
    """规范化非流式响应。"""

    id: str = ""
    model: str = ""
    created: int = 0
    parts: tuple[Part, ...] = ()
    finish_reason: FinishReason = FinishReason.STOP
    stop_sequence: str = ""
    usage: Usage = field(default_factory=Usage)
    status: str = "completed"
    error: StreamError | None = None


class EventKind(str, Enum):
    """流式事件类型。"""

    START = "start"
    TEXT_DELTA = "text_delta"
    REASONING_DELTA = "reasoning_delta"
    REFUSAL_DELTA = "refusal_delta"
    TOOL_CALL_START = "tool_call_start"
    TOOL_CALL_DELTA = "tool_call_delta"
    TOOL_CALL_END = "tool_call_end"
    USAGE = "usage"
    FINISH = "finish"
    ERROR = "error"
    PING = "ping"


@dataclass(frozen=True)
class Event:
    """规范化流式事件。"""

    kind: EventKind
    text: str = ""
    index: int = 0
    tool_call_id: str = ""
    tool_name: str = ""
    arguments_delta: str = ""
    finish_reason: FinishReason | None = None
    stop_sequence: str = ""
    usage: Usage | None = None
    error: StreamError | None = None
    id: str = ""
    model: str = ""


@dataclass(frozen=True)
class Frame:
    """一帧编码后的 SSE。

    Attributes
    ----------
    event:
        SSE 事件名；空串表示匿名 data 帧。
    """

    event: str = ""
    data: str = ""

    @property
    def is_done(self) -> bool:
        """是否为 `[DONE]` 结束哨兵。"""
        return self.data == "[DONE]"


def estimate_tokens(text: str) -> int:
    """粗略估算文本 token 数。

    仅用于 Anthropic `message_start` 里必须给一个输入计数的场景——真实的
    usage 帧到达后会被覆盖。**绝不用于计费**。

    Parameters
    ----------
    text:
        待估算文本。

    Returns
    -------
    int
        估算值；空文本返回 0。
    """
    if not text:
        return 0
    # 混合中英文的保守估计：约 4 字符 / token。
    return max(1, len(text) // 4)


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
    "StreamError",
    "Tool",
    "ToolChoice",
    "ToolChoiceMode",
    "Usage",
    "estimate_tokens",
]