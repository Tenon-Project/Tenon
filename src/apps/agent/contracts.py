"""Agent 的对外契约常量。

集中定义跨层共享的字符串：前端按这些值分派渲染，后端按这些值校验入参。
把它们写在同一个模块里，避免 API、consumer、service 三处各写一份字面量
之后悄悄漂移（前端拿到一个后端已经不认的 `type` 时只会静默不渲染）。

约定：**枚举值的权威定义只有一份**。状态机的取值集合在 `models.py`，
这里只放「跨进程/跨语言」需要同一份字面量的部分。
"""
from __future__ import annotations


# 出站事件统一用 `{"action": "agent:event", "data": {"type": ..., ...}}`
# 信封；`data.type` 取自下表。新增事件必须同时加进 `EVENT_TYPES`，
# consumer 的测试会校验它没有漏登记。

class EventType:
    """会话事件类型。

    Attributes
    ----------
    SESSION_READY:
        连接建立完成，携带 `last_seq` 供客户端决定是否重放。
    SESSION_MODE_CHANGED:
        会话模式切换结果。
    RUN_STARTED:
        一次运行开始，携带本次使用的模型展示名。
    ASSISTANT_DELTA:
        回答的流式增量；客户端按序拼装。
    ASSISTANT_MESSAGE:
        一条完整的助手消息（工具调用轮次之间使用）。
    TOOL_CALL_STARTED / TOOL_CALL_FINISHED:
        工具调用的开始与结束；前端据此渲染工具卡。
    APPROVAL_REQUIRED:
        高危工具需要用户确认。
    APPROVAL_RESOLVED:
        审批已有决策，其他端应同步失效提示。
    RUN_COMPLETED / RUN_FAILED / RUN_CANCELLED / RUN_ABORTING:
        运行的终态与中止过渡态。
    ERROR:
        命令级错误；载荷含 `code` 与 `message`。
    PONG:
        心跳应答。
    """

    SESSION_READY = "session.ready"
    SESSION_MODE_CHANGED = "session.mode_changed"
    #: 首次会话结束后自动生成的标题；经会话组同步到全部连接。
    SESSION_TITLE = "session.title"
    #: 会话历史被截断（编辑消息导致）。载荷含 `from_seq`，前端据此丢弃
    #: 该序号起的本地渲染；多标签页必须同步，否则会出现"一处改了、另一处
    #: 还留着旧回答"。
    SESSION_TRUNCATED = "session.truncated"
    RUN_STARTED = "run.started"
    ASSISTANT_DELTA = "assistant.delta"
    ASSISTANT_MESSAGE = "assistant.message"
    TOOL_CALL_STARTED = "tool_call.started"
    TOOL_CALL_FINISHED = "tool_call.finished"
    APPROVAL_REQUIRED = "approval.required"
    APPROVAL_RESOLVED = "approval.resolved"
    #: Agent 提出结构化问题，前端据此弹选择面板。
    QUESTION_ASKED = "question.asked"
    FORM_RESPONSE = "form.response"
    CONTEXT_USAGE = "context.usage"
    RUN_COMPLETED = "run.completed"
    RUN_FAILED = "run.failed"
    RUN_CANCELLED = "run.cancelled"
    RUN_ABORTING = "run.aborting"
    ERROR = "error"
    PONG = "pong"


#: 全部事件类型；用于校验落库的事件类型没有拼错。
EVENT_TYPES = frozenset({
    EventType.SESSION_READY,
    EventType.SESSION_MODE_CHANGED,
    EventType.SESSION_TITLE,
    EventType.SESSION_TRUNCATED,
    EventType.RUN_STARTED,
    EventType.ASSISTANT_DELTA,
    EventType.ASSISTANT_MESSAGE,
    EventType.TOOL_CALL_STARTED,
    EventType.TOOL_CALL_FINISHED,
    EventType.APPROVAL_REQUIRED,
    EventType.APPROVAL_RESOLVED,
    EventType.QUESTION_ASKED,
    EventType.FORM_RESPONSE,
    EventType.CONTEXT_USAGE,
    EventType.RUN_COMPLETED,
    EventType.RUN_FAILED,
    EventType.RUN_CANCELLED,
    EventType.RUN_ABORTING,
    EventType.ERROR,
    EventType.PONG,
})


class CommandType:
    """客户端可发起的命令。

    外层 action 固定为 `agent:command`，`data.type` 取下列值。
    """

    SEND = "chat.send"
    RESUME = "chat.resume"
    CONFIRM = "chat.confirm"
    ABORT = "chat.abort"
    MODE_SWITCH = "chat.mode_switch"
    COMPACT = "chat.compact"
    #: 回答 Agent 提出的结构化问题。与审批不同：审批是二值决策，
    #: 这里的载荷是「问题 id → 用户回答」的映射。
    ANSWER = "chat.answer"
    UI_RESPONSE = "chat.ui_response"
    FORM_STATE = "chat.form_state"
    #: 编辑最新一条用户消息并重新发送。
    #:
    #: 语义是「回到那一轮」：删除该 run 的回复及之后所有消息，再用新的
    #: 内容重新发起运行。仅允许编辑最后一条用户消息——编辑中间某条会
    #: 连带丢弃其后整段对话，破坏性远超"改个错字"。
    EDIT = "chat.edit"


COMMAND_TYPES = frozenset({
    CommandType.SEND,
    CommandType.RESUME,
    CommandType.CONFIRM,
    CommandType.ABORT,
    CommandType.MODE_SWITCH,
    CommandType.COMPACT,
    CommandType.ANSWER,
    CommandType.UI_RESPONSE,
    CommandType.FORM_STATE,
    CommandType.EDIT,
})


class ErrorCode:
    """命令级错误码。

    前端按 `code` 分支提示；新增码必须加进 `ERROR_CODES`，避免前端拿到
    无法识别的码只能显示一句含糊的"操作失败"。
    """

    INVALID_CONTENT = "INVALID_CONTENT"
    EMPTY_CONTENT = "EMPTY_CONTENT"
    INVALID_REQUEST = "INVALID_REQUEST"
    INVALID_DECISION = "INVALID_DECISION"
    INVALID_MODE = "INVALID_MODE"
    UNKNOWN_COMMAND = "UNKNOWN_COMMAND"
    RUN_IN_PROGRESS = "RUN_IN_PROGRESS"
    NO_RUNNING_TASK = "NO_RUNNING_TASK"
    MODEL_UNAVAILABLE = "MODEL_UNAVAILABLE"
    MODEL_SWITCH_FAILED = "MODEL_SWITCH_FAILED"
    MODEL_FORBIDDEN = "MODEL_FORBIDDEN"
    USER_UNAVAILABLE = "USER_UNAVAILABLE"
    APPROVAL_FAILED = "APPROVAL_FAILED"
    COMMAND_FAILED = "COMMAND_FAILED"
    NOT_IMPLEMENTED = "NOT_IMPLEMENTED"


ERROR_CODES = frozenset({
    ErrorCode.INVALID_CONTENT,
    ErrorCode.EMPTY_CONTENT,
    ErrorCode.INVALID_REQUEST,
    ErrorCode.INVALID_DECISION,
    ErrorCode.INVALID_MODE,
    ErrorCode.UNKNOWN_COMMAND,
    ErrorCode.RUN_IN_PROGRESS,
    ErrorCode.NO_RUNNING_TASK,
    ErrorCode.MODEL_UNAVAILABLE,
    ErrorCode.MODEL_SWITCH_FAILED,
    ErrorCode.MODEL_FORBIDDEN,
    ErrorCode.USER_UNAVAILABLE,
    ErrorCode.APPROVAL_FAILED,
    ErrorCode.COMMAND_FAILED,
    ErrorCode.NOT_IMPLEMENTED,
})


#: 单条用户消息的最大字符数，防御异常载荷。
MAX_CONTENT_LENGTH = 100_000

#: 单次消息/事件查询的默认与最大条数。
#:
#: 会话历史一次性返回：前端把全部消息放进内存，渲染层用虚拟滚动只挂载
#: 可见区。截断历史会把"往上翻"变成必须分页加载，而分页在 prepend 场景
#: 下还要维持阅读位置，复杂且容易出错。上限与 `util.pageUtils` 的
#: `DEFAULT_MAX_PAGE_SIZE` 保持一致，避免接口层校验先拒掉请求。
DEFAULT_PAGE_SIZE = 1000
MAX_PAGE_SIZE = 1000


__all__ = [
    "COMMAND_TYPES",
    "DEFAULT_PAGE_SIZE",
    "ERROR_CODES",
    "EVENT_TYPES",
    "MAX_CONTENT_LENGTH",
    "MAX_PAGE_SIZE",
    "CommandType",
    "ErrorCode",
    "EventType",
]
