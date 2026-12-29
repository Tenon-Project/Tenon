"""Guard 插件 SDK。

插件只写短名，宿主自动补全为 ``plugin:<id>/<kind>``；发起身份来自当前
插件调用上下文，不接受调用方自行传入 requester。
"""
from __future__ import annotations

from collections.abc import Callable, Mapping
from dataclasses import dataclass, field
from typing import TypeVar

from src.plugin_sdk.runtime import get_actor_user_id

F = TypeVar("F", bound=Callable)

_HANDLER_REGISTRY: dict[str, dict[str, dict[str, Callable]]] = {}
_EXTENSION_REGISTRY: dict[str, dict[str, dict[str, Callable]]] = {}


@dataclass(frozen=True, slots=True)
class ScopeRef:
    """插件侧资源范围引用。"""

    kind: str
    id: str
    parent: "ScopeRef | None" = None


@dataclass(frozen=True, slots=True)
class ExecuteContext:
    """插件执行器上下文。"""

    guard_id: str
    revision: int
    kind_id: str
    payload: Mapping[str, object]
    payload_hash: str
    actor_user_id: int | None
    approved_by: tuple[int, ...]
    idempotency_key: str


@dataclass(frozen=True, slots=True)
class ExecuteResult:
    """插件执行器返回。"""

    ok: bool
    accepted: bool = False
    status: str = ""
    detail: Mapping[str, object] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class UndoContext:
    """插件撤销上下文。"""

    guard_id: str
    revision: int
    kind_id: str
    payload: Mapping[str, object]
    actor_user_id: int | None


@dataclass(frozen=True, slots=True)
class UndoResult:
    """插件撤销结果。"""

    ok: bool
    detail: Mapping[str, object] = field(default_factory=dict)


@dataclass(frozen=True, slots=True)
class TerminalContext:
    """插件终态收敛上下文。"""

    guard_id: str
    kind_id: str
    status: str
    reason: str
    payload: Mapping[str, object]
    actor_user_id: int | None


@dataclass(frozen=True, slots=True)
class InvalidationVerdict:
    """插件失效检查结论。"""

    valid: bool
    reason: str = ""


@dataclass(frozen=True, slots=True)
class RiskFinding:
    """插件风险评估结果。"""

    risk: int
    code: str
    message: str = ""


@dataclass(frozen=True, slots=True)
class Headline:
    """预览卡片顶部标题摘要。"""

    action: str
    object_kind: str
    count: int | None = None
    object_label: str | None = None

    def to_dict(self) -> dict[str, object]:
        """转换为可 JSON 序列化的标准字典。"""
        return {
            "action": self.action,
            "object_kind": self.object_kind,
            "count": self.count,
            "object_label": self.object_label,
        }


@dataclass(frozen=True, slots=True)
class Summary:
    """纯文本摘要区块。"""

    text: str

    def to_dict(self) -> dict[str, object]:
        """转换为可 JSON 序列化的标准字典。"""
        return {"type": "summary", "text": self.text}


@dataclass(frozen=True, slots=True)
class KeyValues:
    """键值对区块。"""

    items: tuple[tuple[str, str], ...]
    redacted_keys: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, object]:
        """转换为可 JSON 序列化的标准字典。"""
        return {
            "type": "key_values",
            "items": [[key, value] for key, value in self.items],
            "redacted_keys": list(self.redacted_keys),
        }


@dataclass(frozen=True, slots=True)
class DangerSpan:
    """代码块中的危险片段标注。"""

    start: int
    end: int
    reason: str

    def to_dict(self) -> dict[str, object]:
        """转换为可 JSON 序列化的标准字典。"""
        return {
            "start": self.start,
            "end": self.end,
            "reason": self.reason,
        }


@dataclass(frozen=True, slots=True)
class CodeBlock:
    """代码区块。"""

    code: str
    language: str = ""
    danger_spans: tuple[DangerSpan, ...] = ()

    def to_dict(self) -> dict[str, object]:
        """转换为可 JSON 序列化的标准字典。"""
        return {
            "type": "code",
            "code": self.code,
            "language": self.language,
            "danger_spans": [span.to_dict() for span in self.danger_spans],
        }


@dataclass(frozen=True, slots=True)
class TargetRef:
    """单个目标引用。"""

    id: str
    label: str
    status: str = "unknown"
    note: str = ""

    def to_dict(self) -> dict[str, object]:
        """转换为可 JSON 序列化的标准字典。"""
        return {
            "id": self.id,
            "label": self.label,
            "status": self.status,
            "note": self.note,
        }


@dataclass(frozen=True, slots=True)
class TargetsBlock:
    """目标资源清单区块。"""

    kind: str
    items: tuple[TargetRef, ...] = ()
    total: int = 0

    def to_dict(self) -> dict[str, object]:
        """转换为可 JSON 序列化的标准字典。"""
        return {
            "type": "targets",
            "kind": self.kind,
            "total": self.total,
            "items": [item.to_dict() for item in self.items],
        }


@dataclass(frozen=True, slots=True)
class FileRef:
    """待分发或操作的文件引用。"""

    name: str
    size: int = 0
    dest_path: str = ""
    overwrite: bool = False
    sha256_short: str = ""

    def to_dict(self) -> dict[str, object]:
        """转换为可 JSON 序列化的标准字典。"""
        return {
            "name": self.name,
            "size": self.size,
            "dest_path": self.dest_path,
            "overwrite": self.overwrite,
            "sha256_short": self.sha256_short,
        }


@dataclass(frozen=True, slots=True)
class FilesBlock:
    """文件列表区块。"""

    items: tuple[FileRef, ...] = ()

    def to_dict(self) -> dict[str, object]:
        """转换为可 JSON 序列化的标准字典。"""
        return {
            "type": "files",
            "items": [item.to_dict() for item in self.items],
        }


@dataclass(frozen=True, slots=True)
class PlanStep:
    """执行计划的单个步骤。"""

    label: str
    detail: str = ""
    at: str | None = None
    batch: int | None = None

    def to_dict(self) -> dict[str, object]:
        """转换为可 JSON 序列化的标准字典。"""
        return {
            "label": self.label,
            "detail": self.detail,
            "at": self.at,
            "batch": self.batch,
        }


@dataclass(frozen=True, slots=True)
class PlanBlock:
    """分批或定时执行计划区块。"""

    steps: tuple[PlanStep, ...] = ()
    strategy: str = ""

    def to_dict(self) -> dict[str, object]:
        """转换为可 JSON 序列化的标准字典。"""
        return {
            "type": "plan",
            "strategy": self.strategy,
            "steps": [step.to_dict() for step in self.steps],
        }


@dataclass(frozen=True, slots=True)
class Diff:
    """前后差异区块。"""

    before: str
    after: str

    def to_dict(self) -> dict[str, object]:
        """转换为可 JSON 序列化的标准字典。"""
        return {
            "type": "diff",
            "before": self.before,
            "after": self.after,
        }


@dataclass(frozen=True, slots=True)
class ImpactFactor:
    """单条影响因素。"""

    label_key: str
    risk: int
    detail: str = ""

    def to_dict(self) -> dict[str, object]:
        """转换为可 JSON 序列化的标准字典。"""
        return {
            "label_key": self.label_key,
            "risk": int(self.risk),
            "detail": self.detail,
        }


@dataclass(frozen=True, slots=True)
class ImpactBlock:
    """影响评估区块。"""

    reversible: bool = False
    undo_window_s: int | None = None
    factors: tuple[ImpactFactor, ...] = ()

    def to_dict(self) -> dict[str, object]:
        """转换为可 JSON 序列化的标准字典。"""
        return {
            "type": "impact",
            "reversible": self.reversible,
            "undo_window_s": self.undo_window_s,
            "factors": [factor.to_dict() for factor in self.factors],
        }


@dataclass(frozen=True, slots=True)
class ToolArgItem:
    """工具调用的单个参数项。"""

    key: str
    value: str
    redacted: bool = False

    def to_dict(self) -> dict[str, object]:
        """转换为可 JSON 序列化的标准字典。"""
        return {
            "key": self.key,
            "value": self.value,
            "redacted": self.redacted,
        }


@dataclass(frozen=True, slots=True)
class ToolArgsBlock:
    """Agent 工具参数区块。"""

    tool_name: str
    tool_title: str = ""
    args: tuple[ToolArgItem, ...] = ()
    rationale: str = ""

    def to_dict(self) -> dict[str, object]:
        """转换为可 JSON 序列化的标准字典。"""
        return {
            "type": "tool_args",
            "tool_name": self.tool_name,
            "tool_title": self.tool_title,
            "rationale": self.rationale,
            "args": [arg.to_dict() for arg in self.args],
        }


PreviewBlock = (
    Summary
    | KeyValues
    | CodeBlock
    | Diff
    | TargetsBlock
    | FilesBlock
    | PlanBlock
    | ImpactBlock
    | ToolArgsBlock
)


@dataclass(frozen=True, slots=True)
class PreviewBundle:
    """插件返回的 v2 预览数据构造器。"""

    blocks: tuple[PreviewBlock, ...] = ()
    version: int = 2
    headline: Headline | None = None

    def to_dict(self) -> dict[str, object]:
        """转换为可交给宿主 parse_plugin_preview() 校验的字典。"""
        return {
            "version": self.version,
            "headline": self.headline.to_dict() if self.headline is not None else None,
            "blocks": [block.to_dict() for block in self.blocks],
        }


class GuardError(Exception):
    """SDK 侧 Guard 错误基类。"""


class GuardRequired(GuardError):
    """需要确认或审批。"""


class GuardDenied(GuardError):
    """策略拒绝。"""


class GuardUnresolvable(GuardError):
    """审批人无法解析。"""


class ReceiptInvalid(GuardError):
    """回执无效。"""


class NotOwnedKind(GuardError):
    """不属于当前插件的受控操作类型。"""


def _plugin_kind(kind: str) -> str:
    """把插件短名补全为全名，并拒绝跨插件命名空间。"""
    normalized = str(kind or "").strip()
    invocation = _invocation()
    plugin_id = str(invocation.target_plugin_id or "").strip() if invocation else ""
    if not plugin_id:
        raise NotOwnedKind("无法确定当前插件身份")
    prefix = f"plugin:{plugin_id}/"
    if normalized.startswith("plugin:"):
        if not normalized.startswith(prefix):
            raise NotOwnedKind("不允许操作其他插件的受控操作类型")
        return normalized
    if "/" in normalized:
        raise NotOwnedKind("受控操作类型必须使用短名")
    return f"{prefix}{normalized}"


def _invocation():
    """返回当前插件调用上下文。"""
    from src.apps.plugin.core.invocation import get_current_invocation

    return get_current_invocation()


def _trusted_host_imports():
    """在 SDK 受控函数内临时放行宿主 Guard 模块导入。"""
    from src.apps.plugin.core.sandbox import trusted_internal_imports

    return trusted_internal_imports()


def _actor():
    """构造当前插件调用的 GuardActor。"""
    with _trusted_host_imports():
        from src.apps.core.guard.contracts import ActorKind, GuardActor

    invocation = _invocation()
    plugin_id = str(invocation.target_plugin_id or "").strip() if invocation else ""
    user_id = get_actor_user_id(default=None)
    if user_id is not None:
        return GuardActor(kind=ActorKind.USER, user_id=int(user_id))
    if not plugin_id:
        raise NotOwnedKind("无法确定当前插件身份")
    return GuardActor(
        kind=ActorKind.PLUGIN_WORKER,
        user_id=None,
        automation_ref=f"plugin:{plugin_id}/worker",
    )


def _scope(value: Mapping[str, object] | None):
    """解析范围输入。"""
    if not value:
        return None
    with _trusted_host_imports():
        from src.apps.core.guard.contracts import ScopeRef

    parent_data = value.get("parent")
    parent = _scope(parent_data) if isinstance(parent_data, Mapping) else None
    return ScopeRef(
        kind=str(value.get("kind") or ""),
        id=str(value.get("id") or ""),
        parent=parent,
    )


def preflight(
    *,
    kind: str,
    payload: Mapping[str, object],
    scope: Mapping[str, object] | None = None,
    reason: str = "",
) -> dict[str, object]:
    """预检受控操作并返回结构化结果。

    Args:
        kind: 受控操作短名（宿主自动补全为 ``plugin:<id>/<kind>``）。
        payload: 操作载荷。
        scope: 可选的资源范围引用。
        reason: 可选的操作原因说明。

    Returns:
        含 outcome、risk、回执令牌等字段的预检结果字典。

    Raises:
        NotOwnedKind: 无法确定插件身份或操作他人命名空间时抛出。
    """
    with _trusted_host_imports():
        from src.apps.core.guard.contracts import GuardIntent
        from src.apps.core.guard.services.entry import GuardEntry

    result = GuardEntry().preflight(
        GuardIntent(
            kind_id=_plugin_kind(kind),
            payload=dict(payload),
            scope=_scope(scope),
            reason=reason,
        ),
        _actor(),
    )
    return {
        "outcome": result.outcome.value,
        "risk": int(result.risk),
        "challenge_id": result.challenge_id,
        "payload_hash": result.payload_hash,
        "confirm_strength": (
            result.confirm_strength.value if result.confirm_strength is not None else ""
        ),
        "cooldown_seconds": result.cooldown_seconds,
        "grant_hit": result.grant_hit,
        "receipt": result.receipt.token if result.receipt is not None else "",
    }


def submit(
    *,
    kind: str,
    payload: Mapping[str, object],
    idempotency_key: str,
    scope: Mapping[str, object] | None = None,
    reason: str = "",
) -> dict[str, object]:
    """异步发起受控操作并返回结构化结果。

    Args:
        kind: 受控操作短名。
        payload: 操作载荷。
        idempotency_key: 幂等键，重复提交不会重复发起。
        scope: 可选的资源范围引用。
        reason: 可选的操作原因说明。

    Returns:
        含 outcome、guard_id、status 的结果字典。

    Raises:
        NotOwnedKind: 无法确定插件身份或操作他人命名空间时抛出。
    """
    with _trusted_host_imports():
        from src.apps.core.guard.contracts import GuardIntent
        from src.apps.core.guard.services.entry import GuardEntry

    result = GuardEntry().submit(
        GuardIntent(
            kind_id=_plugin_kind(kind),
            payload=dict(payload),
            scope=_scope(scope),
            reason=reason,
            idempotency_key=idempotency_key,
        ),
        _actor(),
        idempotency_key=idempotency_key,
    )
    return {
        "outcome": result.outcome.value,
        "guard_id": result.guard_id,
        "status": result.status,
    }


def consume_receipt(
    receipt_token: str,
    *,
    kind: str,
    payload: Mapping[str, object],
    scope: Mapping[str, object] | None = None,
) -> None:
    """核销回执；失败时抛出 ``ReceiptInvalid``。

    Args:
        receipt_token: 预检或确认阶段获得的回执令牌。
        kind: 受控操作短名。
        payload: 与回执绑定的操作载荷。
        scope: 可选的资源范围引用。

    Raises:
        ReceiptInvalid: 回执无效、过期或与载荷不匹配时抛出。
        NotOwnedKind: 无法确定插件身份或操作他人命名空间时抛出。
    """
    with _trusted_host_imports():
        from src.apps.core.guard.contracts import ReceiptInvalid as HostReceiptInvalid
        from src.apps.core.guard.services.entry import GuardEntry

    actor = _actor()
    try:
        GuardEntry().consume_receipt(
            receipt_token,
            kind_id=_plugin_kind(kind),
            payload=dict(payload),
            user_id=actor.user_id,
            scope=_scope(scope),
        )
    except HostReceiptInvalid as exc:
        raise ReceiptInvalid(str(exc)) from exc


def get_status(guard_id: str) -> dict[str, object]:
    """查询 Guard 状态；只允许访问本插件的 kind。

    Args:
        guard_id: Guard 记录标识。

    Returns:
        含状态、修订号、风险等级与摘要的状态字典。

    Raises:
        NotOwnedKind: 记录不属于当前插件命名空间时抛出。
    """
    with _trusted_host_imports():
        from src.apps.core.guard.services.entry import GuardEntry

    status = GuardEntry().get_status(guard_id)
    _assert_owned_kind(status.kind_id)
    return {
        "guard_id": status.guard_id,
        "subsystem": status.subsystem,
        "kind_id": status.kind_id,
        "status": status.status,
        "revision": status.revision,
        "risk": int(status.risk),
        "summary": status.summary,
    }


def report_result(
    guard_id: str,
    *,
    ok: bool,
    detail: Mapping[str, object] | None = None,
) -> str:
    """回报业务执行结果；只允许回报本插件的 kind。

    Args:
        guard_id: Guard 记录标识。
        ok: 业务执行是否成功。
        detail: 可选的执行明细。

    Returns:
        宿主回报后的状态字符串。

    Raises:
        NotOwnedKind: 记录不属于当前插件命名空间时抛出。
    """
    with _trusted_host_imports():
        from src.apps.core.guard.services.entry import GuardEntry

    status = GuardEntry().get_status(guard_id)
    _assert_owned_kind(status.kind_id)
    return GuardEntry().report_result(guard_id, ok=ok, detail=detail)


def _assert_owned_kind(kind_id: str) -> None:
    """校验 kind 属于当前插件命名空间。"""
    invocation = _invocation()
    plugin_id = str(invocation.target_plugin_id or "").strip() if invocation else ""
    if not plugin_id or not str(kind_id).startswith(f"plugin:{plugin_id}/"):
        raise NotOwnedKind("不允许访问其他插件的 Guard 记录")


class _ApprovalBackendClient:
    """外部审批后端回传决策的 SDK 客户端。"""

    def report_decision(
        self,
        handle: Mapping[str, object],
        decision: str,
        actor_user_id: int,
        note: str = "",
    ) -> dict[str, object]:
        """把外部审批结论交回 Guard 落票与推进状态。

        Args:
            handle: 宿主签发的外部审批句柄（含 backend_id、external_ref、
                request_id）。
            decision: 审批结论。
            actor_user_id: 作出决策的最终用户 ID。
            note: 可选的决策备注。

        Returns:
            宿主落票后的结果字典。

        Raises:
            NotOwnedKind: 无法确定插件身份时抛出。
        """
        invocation = _invocation()
        plugin_id = str(invocation.target_plugin_id or "").strip() if invocation else ""
        if not plugin_id:
            raise NotOwnedKind("无法确定当前插件身份")
        with _trusted_host_imports():
            from src.apps.core.guard.approval import service as approval_service

        return approval_service.report_backend_decision(
            backend_id=str(handle.get("backend_id") or ""),
            external_ref=str(handle.get("external_ref") or ""),
            request_id=str(handle.get("request_id") or ""),
            decision=decision,
            actor_user_id=int(actor_user_id),
            note=note,
            plugin_id=plugin_id,
        )


backend = _ApprovalBackendClient()


def confirm(
    challenge_id: str,
    *,
    phrase: str = "",
    step_up_token: str = "",
    step_up_method: str = "totp",
) -> dict[str, object]:
    """插件 UI 模式完成确认挑战并返回回执。

    Args:
        challenge_id: 预检阶段获得的挑战标识。
        phrase: 可选的确认短语（用于加强确认）。
        step_up_token: 可选的二次验证令牌。
        step_up_method: 二次验证方式，默认 ``"totp"``。

    Returns:
        含 guard_id、kind_id、回执令牌与过期时间的字典。

    Raises:
        GuardDenied: 缺少最终用户或二次验证失败时抛出。
        NotOwnedKind: 无法确定插件身份时抛出。
    """
    actor = _actor()
    if actor.user_id is None:
        raise GuardDenied("插件 UI 确认需要一个最终用户")
    invocation = _invocation()
    plugin_id = str(invocation.target_plugin_id or "").strip() if invocation else ""
    if not plugin_id:
        raise NotOwnedKind("无法确定当前插件身份")
    verified_method = ""
    if step_up_token:
        with _trusted_host_imports():
            from src.apps.auth.services.two_factor import verify_two_factor
            from src.apps.user_manager.models import User

        user = User.objects.filter(id=actor.user_id, disable=False).first()
        if user is None or not verify_two_factor(
            user,
            step_up_token,
            purpose="plugin_ui_confirm",
            method=step_up_method,
            strict=True,
        ):
            raise GuardDenied("二次验证失败")
        verified_method = step_up_method
    with _trusted_host_imports():
        from src.apps.core.guard.services.entry import GuardEntry

    receipt = GuardEntry().confirm(
        challenge_id,
        actor_user_id=actor.user_id,
        phrase=phrase,
        step_up_method=verified_method,
        confirmed_via=f"plugin_ui:{plugin_id}",
    )
    return {
        "guard_id": receipt.guard_id,
        "kind_id": receipt.kind_id,
        "token": receipt.token,
        "expires_at": receipt.expires_at.isoformat() if receipt.expires_at else None,
    }


def _registration_plugin_id(func: Callable) -> str:
    """解析声明处理函数的插件身份。

    优先使用沙箱导入上下文，其次从 ``plugins.<id>.backend`` 模块名推断，
    最后回退当前插件调用上下文。无法确定时失败关闭。
    """
    try:
        with _trusted_host_imports():
            from src.apps.plugin.core.sandbox import current_plugin_id

        sandbox_id = current_plugin_id()
    except Exception:
        sandbox_id = ""
    if sandbox_id:
        return sandbox_id
    try:
        module_name = str(func.__module__)
    except AttributeError:
        module_name = ""
    parts = module_name.split(".")
    if len(parts) >= 2 and parts[0] == "plugins":
        return parts[1]
    invocation = _invocation()
    if invocation is not None:
        target = str(invocation.target_plugin_id or "").strip()
        if target:
            return target
    raise GuardError("无法确定声明 Guard 处理函数的插件身份")


def _register(kind: str, handler_name: str, func: F) -> F:
    """登记插件本地处理函数（注册期不依赖调用上下文）。"""
    full_kind = str(kind or "").strip()
    if not full_kind:
        raise ValueError("受控操作类型不能为空")
    plugin_id = _registration_plugin_id(func)
    bucket = _HANDLER_REGISTRY.setdefault(plugin_id, {}).setdefault(full_kind, {})
    bucket[handler_name] = func
    return func


def _register_extension(category: str, name: str, func: F) -> F:
    """登记范围解析器、审批人来源或风险评估器。"""
    normalized = str(name or "").strip()
    if not normalized:
        raise ValueError("扩展点名称不能为空")
    plugin_id = _registration_plugin_id(func)
    bucket = _EXTENSION_REGISTRY.setdefault(plugin_id, {}).setdefault(category, {})
    if normalized in bucket:
        raise ValueError(f"重复声明 {category}:{normalized}")
    bucket[normalized] = func
    return func


def executor(kind: str):
    """注册受控操作的执行器。

    Args:
        kind: 受控操作短名。

    Returns:
        装饰器函数。
    """

    def decorator(func: F) -> F:
        """登记受控操作的执行函数。"""
        return _register(kind, "execute", func)

    return decorator


def invalidator(kind: str):
    """注册受控操作的失效检查函数。

    Args:
        kind: 受控操作短名。

    Returns:
        装饰器函数。
    """

    def decorator(func: F) -> F:
        """登记受控操作的失效检查函数。"""
        return _register(kind, "invalidation", func)

    return decorator


def undo(kind: str):
    """注册受控操作的撤销函数。

    Args:
        kind: 受控操作短名。

    Returns:
        装饰器函数。
    """

    def decorator(func: F) -> F:
        """登记受控操作的撤销函数。"""
        return _register(kind, "undo", func)

    return decorator


def summary(kind: str):
    """注册受控操作的摘要函数。

    Args:
        kind: 受控操作短名。

    Returns:
        装饰器函数。
    """

    def decorator(func: F) -> F:
        """登记受控操作的摘要函数。"""
        return _register(kind, "summary", func)

    return decorator


def preview(kind: str):
    """注册受控操作的预览函数。

    Args:
        kind: 受控操作短名。

    Returns:
        装饰器函数。
    """

    def decorator(func: F) -> F:
        """登记受控操作的预览函数。"""
        return _register(kind, "preview", func)

    return decorator


def reviser(kind: str):
    """注册受控操作的修订校验函数。

    Args:
        kind: 受控操作短名。

    Returns:
        装饰器函数。
    """

    def decorator(func: F) -> F:
        """登记受控操作的修订校验函数。"""
        return _register(kind, "revise", func)

    return decorator


def on_terminal(kind: str):
    """注册受控操作的终态收敛函数。

    Args:
        kind: 受控操作短名。

    Returns:
        装饰器函数。
    """

    def decorator(func: F) -> F:
        """登记受控操作的终态收敛函数。"""
        return _register(kind, "on_terminal", func)

    return decorator


def scope_reviewers(scope_kind: str):
    """注册资源范围的审批人解析函数。

    Args:
        scope_kind: 资源范围类型。

    Returns:
        装饰器函数。
    """

    def decorator(func: F) -> F:
        """登记资源范围的审批人解析函数。"""
        return _register_extension("scope_reviewers", scope_kind, func)

    return decorator


def scope_viewers(scope_kind: str):
    """注册资源范围的只读可见者解析函数。

    Args:
        scope_kind: 资源范围类型。

    Returns:
        装饰器函数。
    """

    def decorator(func: F) -> F:
        """登记资源范围的只读可见者解析函数。"""
        return _register_extension("scope_viewers", scope_kind, func)

    return decorator


def reviewer_source(source_id: str):
    """注册动态审批人来源。

    Args:
        source_id: 审批人来源标识。

    Returns:
        装饰器函数。
    """

    def decorator(func: F) -> F:
        """登记动态审批人来源函数。"""
        return _register_extension("reviewer_source", source_id, func)

    return decorator


def assessor(assessor_id: str):
    """注册风险同步评估器。

    Args:
        assessor_id: 评估器标识。

    Returns:
        装饰器函数。
    """

    def decorator(func: F) -> F:
        """登记风险同步评估函数。"""
        return _register_extension("assessor", assessor_id, func)

    return decorator


def on_event(event_name: str):
    """注册 Guard 事件处理函数。

    Args:
        event_name: Guard 事件名称。

    Returns:
        装饰器函数。
    """

    def decorator(func: F) -> F:
        """登记 Guard 事件处理函数。"""
        return _register_extension("event", event_name, func)

    return decorator


def notify_scope_members_changed(scope: Mapping[str, object] | ScopeRef) -> int:
    """通知宿主范围成员变化，刷新相关待办索引。

    Args:
        scope: 范围引用（映射或 :class:`ScopeRef`）。

    Returns:
        本次刷新的待办条目数量。
    """
    if isinstance(scope, ScopeRef):
        scope_kind, scope_id = scope.kind, scope.id
    else:
        scope_kind = str(scope.get("kind") or "")
        scope_id = str(scope.get("id") or "")
    with _trusted_host_imports():
        from src.apps.core.guard.approval.inbox import refresh_scope_members

    return refresh_scope_members(scope_kind, scope_id)


def registered_handlers(
    plugin_id: str | None = None,
) -> dict[str, dict[str, Callable]]:
    """返回已登记的插件处理函数快照。

    未指定 ``plugin_id`` 时合并所有插件（仅供诊断），插件加载路径必须传入
    明确身份，避免重名 kind 相互覆盖。

    Args:
        plugin_id: 可选的插件 ID；缺省时合并全部插件。

    Returns:
        ``{kind: {handler_name: callable}}`` 形式的快照字典。
    """
    if plugin_id is not None:
        return {
            kind: dict(handlers)
            for kind, handlers in _HANDLER_REGISTRY.get(plugin_id, {}).items()
        }
    merged: dict[str, dict[str, Callable]] = {}
    for kinds in _HANDLER_REGISTRY.values():
        for kind, handlers in kinds.items():
            merged.setdefault(kind, {}).update(handlers)
    return merged


def registered_extensions(
    plugin_id: str,
) -> dict[str, dict[str, Callable]]:
    """返回插件登记的范围、审批人来源与评估器扩展。

    Args:
        plugin_id: 插件 ID。

    Returns:
        ``{category: {name: callable}}`` 形式的扩展快照字典。
    """
    return {
        category: dict(items)
        for category, items in _EXTENSION_REGISTRY.get(plugin_id, {}).items()
    }


def clear_registered_handlers(plugin_id: str) -> None:
    """清空插件的处理函数与扩展登记，供重载与卸载使用。"""
    _HANDLER_REGISTRY.pop(plugin_id, None)
    _EXTENSION_REGISTRY.pop(plugin_id, None)
