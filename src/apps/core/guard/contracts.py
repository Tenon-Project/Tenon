"""Guard 内核冻结契约。

跨层对象全部使用不可变 dataclass 或枚举；业务模块、插件 SDK 与 API 层共享
这些类型，避免各自维护一套字典协议。
"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import datetime
from enum import IntEnum, StrEnum
from typing import Protocol, runtime_checkable


class Risk(IntEnum):
    """风险等级。"""

    NONE = 0
    LOW = 1
    MEDIUM = 2
    HIGH = 3
    CRITICAL = 4

    @classmethod
    def parse(cls, value: object) -> "Risk":
        """把外部输入解析为风险等级，未知值失败关闭。"""
        if isinstance(value, Risk):
            return value
        try:
            return cls(int(value))
        except (TypeError, ValueError) as exc:
            raise ValueError(f"未知风险等级: {value!r}") from exc


class Outcome(StrEnum):
    """预检或路由结果。"""

    PASS = "pass"
    CONFIRM = "confirm"
    APPROVAL = "approval"
    DENY = "deny"


class Mode(StrEnum):
    """执行模式。"""

    INTERACTIVE = "interactive"
    ASYNC = "async"


class ActorKind(StrEnum):
    """发起者类型。"""

    USER = "user"
    AGENT = "agent"
    MCP = "mcp"
    AUTOMATION = "automation"
    PLUGIN_WORKER = "plugin_worker"


class ConfirmStrength(StrEnum):
    """操作确认强度。"""

    NONE = "none"
    CLICK = "click"
    TYPE_PHRASE = "type_phrase"
    STEP_UP = "step_up"


class GrantLifetime(StrEnum):
    """预授权有效期类型。"""

    ONCE = "once"
    SESSION = "session"
    UNTIL = "until"
    FOREVER = "forever"


class ConfirmationStatus(StrEnum):
    """操作确认状态。"""

    CHALLENGED = "challenged"
    CONFIRMED = "confirmed"
    COOLING = "cooling"
    DISPATCHED = "dispatched"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    EXPIRED = "expired"
    CANCELLED = "cancelled"
    INVALIDATED = "invalidated"


class RequestStatus(StrEnum):
    """团队审批状态。"""

    ASSESSING = "assessing"
    PENDING = "pending"
    CHANGES_REQUESTED = "changes_requested"
    APPROVED = "approved"
    DISPATCHED = "dispatched"
    SUCCEEDED = "succeeded"
    FAILED = "failed"
    REJECTED = "rejected"
    WITHDRAWN = "withdrawn"
    INVALIDATED = "invalidated"
    CANCELLED = "cancelled"
    ERRORED = "errored"


@dataclass(frozen=True, slots=True)
class ScopeRef:
    """资源范围引用。"""

    kind: str
    id: str
    parent: "ScopeRef | None" = None

    def chain(self) -> tuple["ScopeRef", ...]:
        """返回从具体到宽泛的范围链。"""
        items: list[ScopeRef] = []
        current: ScopeRef | None = self
        while current is not None:
            items.append(current)
            current = current.parent
        return tuple(items)

    def to_dict(self) -> dict[str, object]:
        """序列化为可存 JSON 的结构。"""
        return {
            "kind": self.kind,
            "id": self.id,
            "parent": self.parent.to_dict() if self.parent is not None else None,
        }

    @classmethod
    def from_dict(cls, data: Mapping[str, object] | None) -> "ScopeRef | None":
        """从 JSON 结构恢复范围；结构非法时返回 None。"""
        if not isinstance(data, Mapping):
            return None
        kind = str(data.get("kind") or "").strip()
        scope_id = str(data.get("id") or "").strip()
        if not kind or not scope_id:
            return None
        parent_data = data.get("parent")
        parent = cls.from_dict(parent_data) if isinstance(parent_data, Mapping) else None
        return cls(kind=kind, id=scope_id, parent=parent)


@dataclass(frozen=True, slots=True)
class GuardActor:
    """发起者身份。

    ``owner_user_id`` 仅用于自动化发起者：注册定时任务 / Agent 任务时声明的
    负责人。人工发起者直接使用 ``user_id``，不需要该字段。
    """

    kind: ActorKind
    user_id: int | None
    session_ref: str = ""
    automation_ref: str = ""
    owner_user_id: int | None = None

    def __post_init__(self) -> None:
        """校验 user_id 与 owner_user_id 均为正整数或 None。"""
        if self.user_id is not None and (
            isinstance(self.user_id, bool) or self.user_id <= 0
        ):
            raise ValueError("user_id 必须是正整数或 None")
        if self.owner_user_id is not None and (
            isinstance(self.owner_user_id, bool) or self.owner_user_id <= 0
        ):
            raise ValueError("owner_user_id 必须是正整数或 None")


@dataclass(frozen=True, slots=True)
class GuardIntent:
    """业务想做的一件事。"""

    kind_id: str
    payload: Mapping[str, object]
    scope: ScopeRef | None = None
    declared_risk: Risk | None = None
    reason: str = ""
    idempotency_key: str = ""

    def __post_init__(self) -> None:
        """校验 kind_id 非空且 payload 为映射。"""
        if not self.kind_id.strip():
            raise ValueError("kind_id 不能为空")
        if not isinstance(self.payload, Mapping):
            raise TypeError("payload 必须是映射")


@dataclass(frozen=True, slots=True)
class RiskFinding:
    """单个评估器给出的风险结论。"""

    assessor_id: str
    risk: Risk
    explanation: str
    categories: tuple[str, ...] = ()
    metadata: Mapping[str, object] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class Summary:
    """确认或审批卡片中的纯文本摘要。"""

    text: str


@dataclass(frozen=True, slots=True)
class KeyValues:
    """键值对区块。"""

    items: tuple[tuple[str, str], ...]
    redacted_keys: tuple[str, ...] = ()


@dataclass(frozen=True, slots=True)
class DangerSpan:
    """代码块中的危险片段标注。"""

    start: int
    end: int
    reason: str


@dataclass(frozen=True, slots=True)
class CodeBlock:
    """代码区块。"""

    code: str
    language: str = ""
    danger_spans: tuple[DangerSpan, ...] = ()


@dataclass(frozen=True, slots=True)
class ResourceList:
    """资源列表区块。"""

    kind: str
    items: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class Diff:
    """前后差异区块。"""

    before: str
    after: str


@dataclass(frozen=True, slots=True)
class DryRunResult:
    """干跑结果区块。"""

    ok: bool
    output: str


@dataclass(frozen=True, slots=True)
class RiskNote:
    """风险说明区块。"""

    risk: Risk
    message: str


@dataclass(frozen=True, slots=True)
class Link:
    """链接区块。"""

    label: str
    url: str


@dataclass(frozen=True, slots=True)
class Headline:
    """预览卡片顶部标题摘要。"""

    action: str
    object_kind: str
    count: int | None = None
    object_label: str | None = None


@dataclass(frozen=True, slots=True)
class TargetRef:
    """单个目标引用。"""

    id: str
    label: str
    status: str = "unknown"
    note: str = ""


@dataclass(frozen=True, slots=True)
class TargetsBlock:
    """目标资源清单区块。"""

    kind: str
    items: tuple[TargetRef, ...] = ()
    total: int = 0


@dataclass(frozen=True, slots=True)
class FileRef:
    """待分发或操作的文件引用。"""

    name: str
    size: int = 0
    dest_path: str = ""
    overwrite: bool = False
    sha256_short: str = ""


@dataclass(frozen=True, slots=True)
class FilesBlock:
    """文件列表区块。"""

    items: tuple[FileRef, ...] = ()


@dataclass(frozen=True, slots=True)
class ImpactFactor:
    """单条影响因素。"""

    label_key: str
    risk: Risk
    detail: str = ""


@dataclass(frozen=True, slots=True)
class ImpactBlock:
    """影响评估区块。"""

    reversible: bool = False
    undo_window_s: int | None = None
    factors: tuple[ImpactFactor, ...] = ()


@dataclass(frozen=True, slots=True)
class ToolArgItem:
    """工具调用的单个参数项。"""

    key: str
    value: str
    redacted: bool = False


@dataclass(frozen=True, slots=True)
class ToolArgsBlock:
    """Agent 工具参数区块。"""

    tool_name: str
    tool_title: str = ""
    args: tuple[ToolArgItem, ...] = ()
    rationale: str = ""


@dataclass(frozen=True, slots=True)
class PlanStep:
    """执行计划的单个步骤。"""

    label: str
    detail: str = ""
    at: str | None = None
    batch: int | None = None


@dataclass(frozen=True, slots=True)
class PlanBlock:
    """分批或定时执行计划区块。"""

    steps: tuple[PlanStep, ...] = ()
    strategy: str = ""


PreviewBlock = (
    Summary
    | KeyValues
    | CodeBlock
    | ResourceList
    | Diff
    | DryRunResult
    | RiskNote
    | Link
    | TargetsBlock
    | FilesBlock
    | ImpactBlock
    | ToolArgsBlock
    | PlanBlock
)


@dataclass(frozen=True, slots=True)
class PreviewBundle:
    """确认卡片、审批详情、邮件与 IM 共用的预览数据。"""

    blocks: tuple[PreviewBlock, ...] = ()
    version: int = 2
    headline: Headline | None = None


@dataclass(frozen=True, slots=True)
class PreflightResult:
    """预检结果。"""

    outcome: Outcome
    risk: Risk
    risk_explanations: tuple[RiskFinding, ...]
    confirm_strength: ConfirmStrength | None
    cooldown_seconds: int
    challenge_id: str
    payload_hash: str
    grant_hit: str | None
    degraded_from: Outcome | None
    preview: PreviewBundle | None
    receipt: "GuardReceipt | None" = None
    step_up_required: bool = False
    kind_id: str = ""
    confirm_phrase: str | None = None
    grantable: Mapping[str, object] | None = None
    plugin_card_ui: Mapping[str, str] | None = None


@dataclass(frozen=True, slots=True)
class GuardReceipt:
    """唯一的通行凭证。"""

    guard_id: str
    kind_id: str
    payload_hash: str
    revision: int
    actor_user_id: int | None
    issued_at: datetime
    expires_at: datetime | None
    token: str


@dataclass(frozen=True, slots=True)
class GuardKindSpec:
    """受控操作类型声明。"""

    id: str
    owner: str
    label_key: str
    payload_schema: type | Mapping[str, object] | None
    base_risk: Risk
    scope_kind: str | None
    assessors: tuple[str, ...]
    grant_match_fields: tuple[str, ...]
    revisable: bool = False
    undoable: bool = False
    async_capable: bool = True
    interactive_capable: bool = True
    default_policy: Mapping[Risk, "RiskPolicy"] | None = None
    agent_risk_bump: bool = False
    handlers: object | None = None
    labels: Mapping[str, str] = field(default_factory=dict)
    ui_component: str = ""
    plugin_dir: str = ""


@dataclass(frozen=True, slots=True)
class StagePolicy:
    """单个审批阶段的策略。"""

    sources: tuple["ReviewerSourceRef", ...]
    quorum: str = "n"
    required: int = 1

    def __post_init__(self) -> None:
        """校验 quorum 与 required 取值合法。"""
        if self.quorum not in {"n", "all"}:
            raise ValueError("quorum 只能是 n 或 all")
        if self.required < 1:
            raise ValueError("required 必须大于等于 1")


@dataclass(frozen=True, slots=True)
class RiskPolicy:
    """某一风险等级下的处理策略。"""

    outcome: str
    confirm_strength: ConfirmStrength = ConfirmStrength.CLICK
    step_up_required: bool = False
    cooldown_seconds: int = 0
    stages: tuple[StagePolicy, ...] = ()
    degrade: str = "full"
    break_glass: bool = True
    grantable: bool = True
    allow_self_approval: bool = False
    transfer: str = "readonly_ok"
    remind_after_hours: int | None = None
    escalate_after_hours: int | None = None
    escalate_to: tuple["ReviewerSourceRef", ...] = ()
    # 通用身份 step-up 与要求真实 MFA 的策略是两回事。
    mfa_required: bool = False

    def __post_init__(self) -> None:
        """校验 outcome、degrade、transfer 与 mfa_required 取值合法。"""
        if type(self.mfa_required) is not bool or (self.mfa_required and not self.step_up_required and self.confirm_strength != ConfirmStrength.STEP_UP):
            raise ValueError("mfa_required requires an identity step-up")
        if self.outcome not in {"pass", "confirm", "approval"}:
            raise ValueError("outcome 只能是 pass/confirm/approval")
        if self.degrade not in {"full", "to_confirm", "none"}:
            raise ValueError("degrade 只能是 full/to_confirm/none")
        if self.transfer not in {"eligible_only", "readonly_ok"}:
            raise ValueError("transfer 只能是 eligible_only/readonly_ok")


@dataclass(frozen=True, slots=True)
class ReviewerSourceRef:
    """审批人来源引用。"""

    kind: str
    value: str = ""

    def to_dict(self) -> dict[str, str]:
        """序列化为 JSON。"""
        return {"kind": self.kind, "value": self.value}

    @classmethod
    def parse(cls, value: object) -> "ReviewerSourceRef":
        """解析 ``kind:value`` 或结构化来源。"""
        if isinstance(value, cls):
            return value
        if isinstance(value, Mapping):
            return cls(
                kind=str(value.get("kind") or "").strip(),
                value=str(value.get("value") or "").strip(),
            )
        text = str(value or "").strip()
        if not text:
            raise ValueError("审批人来源不能为空")
        kind, _, rest = text.partition(":")
        return cls(kind=kind, value=rest)


@dataclass(frozen=True, slots=True)
class ScopeProviderSpec:
    """资源范围提供者声明。"""

    kind: str
    owner: str
    reviewers: object | None = None
    viewers: object | None = None


@dataclass(frozen=True, slots=True)
class ReviewerSourceSpec:
    """审批人来源声明。"""

    id: str
    owner: str
    label_key: str
    resolver: object | None = None


@dataclass(frozen=True, slots=True)
class RiskAssessorSpec:
    """风险评估器声明。

    ``mode="async"`` 表示评估器是协程函数：交互式提交在有界预算内同步等待；
    自动化提交进入 ``assessing``，由 worker 评估完成后继续路由。
    """

    id: str
    owner: str
    applies_to: str = "own"
    assessor: object | None = None
    mode: str = "sync"
    timeout_seconds: float = 8.0

    def __post_init__(self) -> None:
        """校验评估器模式与超时。"""
        if self.mode not in {"sync", "async"}:
            raise ValueError("评估器 mode 只能是 sync 或 async")
        if self.timeout_seconds <= 0:
            raise ValueError("timeout_seconds 必须大于 0")


@dataclass(frozen=True, slots=True)
class ExecuteContext:
    """执行器上下文。"""

    guard_id: str
    revision: int
    kind_id: str
    payload: Mapping[str, object]
    payload_hash: str
    actor: GuardActor
    approved_by: tuple[int, ...]
    idempotency_key: str


@dataclass(frozen=True, slots=True)
class ExecuteResult:
    """执行器返回。"""

    ok: bool
    accepted: bool = False
    status: str = ""
    detail: Mapping[str, object] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class UndoContext:
    """撤销上下文。"""

    guard_id: str
    revision: int
    kind_id: str
    payload: Mapping[str, object]
    actor: GuardActor


@dataclass(frozen=True, slots=True)
class UndoResult:
    """撤销结果。"""

    ok: bool
    detail: Mapping[str, object] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class TerminalContext:
    """终态收敛上下文。"""

    guard_id: str
    kind_id: str
    status: str
    reason: str
    payload: Mapping[str, object]
    actor: GuardActor


@dataclass(frozen=True, slots=True)
class InvalidationVerdict:
    """失效检查结论。"""

    valid: bool
    reason: str = ""


@dataclass(frozen=True, slots=True)
class StageProgress:
    """审批阶段进度。"""

    index: int
    status: str
    required: int
    approved: int
    candidates: tuple[int, ...]


@dataclass(frozen=True, slots=True)
class SubmitResult:
    """异步发起结果。"""

    outcome: Outcome
    guard_id: str
    status: str
    receipt: GuardReceipt | None = None


@dataclass(frozen=True, slots=True)
class GuardStatus:
    """Guard 状态查询结果。"""

    guard_id: str
    subsystem: str
    kind_id: str
    status: str
    revision: int
    risk: Risk
    scope: ScopeRef | None
    summary: str
    created_at: datetime
    updated_at: datetime
    result: Mapping[str, object]
    stages: tuple[StageProgress, ...] = ()


@dataclass(frozen=True, slots=True)
class GuardEventPayload:
    """``guard.*`` 域事件载荷。"""

    guard_id: str
    subsystem: str
    kind_id: str
    kind_owner: str
    scope: ScopeRef | None
    risk: Risk
    status: str
    revision: int
    stage_index: int | None
    actor_user_id: int | None
    requester_user_id: int | None
    recipients_hint: tuple[int, ...]
    summary: str
    link: str
    headline: str = ""


@runtime_checkable
class GuardHandlers(Protocol):
    """受控操作类型的业务处理函数集合。"""

    def resolve_scope(self, payload: Mapping[str, object]) -> ScopeRef | None:
        """从 payload 推导资源范围。"""

    def preview(self, payload: Mapping[str, object], risk: Risk) -> PreviewBundle:
        """生成卡片预览。"""

    def summary(self, payload: Mapping[str, object]) -> str:
        """生成纯文本摘要。"""

    def execute(self, ctx: ExecuteContext) -> ExecuteResult:
        """执行已批准的操作。"""

    def invalidation(self, payload: Mapping[str, object]) -> InvalidationVerdict:
        """检查操作是否仍然有效。"""

    def revise(self, old_payload: Mapping[str, object], new_payload: Mapping[str, object]) -> None:
        """校验并应用修订。"""

    def undo(self, ctx: UndoContext) -> UndoResult:
        """撤销已执行的操作。"""

    def on_terminal(self, ctx: TerminalContext) -> None:
        """在拒绝、取消或失效时让业务收敛。"""


class GuardError(Exception):
    """Guard 基础异常。"""

    code = "GUARD_ERROR"


class GuardRequired(GuardError):
    """业务请求缺少有效回执。"""

    code = "GUARD_REQUIRED"


class GuardDenied(GuardError):
    """策略拒绝。"""

    code = "GUARD_DENIED"


class GuardUnresolvable(GuardError):
    """审批人无法解析且策略禁止降级。"""

    code = "GUARD_UNRESOLVABLE"


class ReceiptInvalid(GuardError):
    """回执无效。"""

    code = "GUARD_RECEIPT_INVALID"


class NotOwnedKind(GuardError):
    """调用方无权发起该受控操作类型。"""

    code = "GUARD_NOT_OWNED_KIND"


class GuardBackendError(GuardError):
    """外部审批后端不可用。"""

    code = "GUARD_BACKEND_ERROR"
