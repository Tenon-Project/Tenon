"""插件业务审批的 Guard SDK 桥。

插件在 ``plugin.yaml`` 声明自有 Guard 类型并用 ``@guard.executor`` 注册
执行器；本模块只负责发起、查询和以最终用户身份投票，不读写任何审批表。
归属插件与最终用户身份均取自当前插件调用上下文。
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

from src.plugin_sdk.errors import PluginConflictError, PluginPermissionError
from src.plugin_sdk.runtime import get_actor_user_id


_OWNER_CONTEXT_KEY = "_sdk_approval_owner"
_STATUS_APPROVED = "approved"
_STATUS_DENIED = "denied"
_STATUS_PENDING = "pending"
_STATUS_UNAVAILABLE = "unavailable"


@dataclass(frozen=True, slots=True)
class BusinessApprovalRequest:
    """一次插件业务审批请求。"""

    kind: str
    operation: str
    resource_id: str
    requester_user_id: int
    reason: str = ""
    idempotency_token: str = ""
    pending_context: Mapping[str, object] = field(default_factory=dict)
    risk: str = "medium"


@dataclass(frozen=True, slots=True)
class BusinessApprovalDecision:
    """宿主返回的业务审批状态。"""

    approval_id: str
    status: str
    resolution_note: str = ""
    reason: str = ""
    resolved_by_user_id: int = 0
    requester_user_id: int = 0
    operation: str = ""
    resource_id: str = ""
    pending_context: Mapping[str, object] = field(default_factory=dict)
    source_status: str = ""

    @property
    def approved(self) -> bool:
        """是否已批准。"""
        return self.status == _STATUS_APPROVED

    @property
    def denied(self) -> bool:
        """是否已拒绝或终结。"""
        return self.status == _STATUS_DENIED

    @property
    def pending(self) -> bool:
        """是否仍在等待确认或审批。"""
        return self.status == _STATUS_PENDING

    @property
    def unavailable(self) -> bool:
        """宿主审批能力是否不可用。"""
        return self.status == _STATUS_UNAVAILABLE


def _trusted_host_imports():
    """在 SDK 受控函数内临时放行宿主模块导入。"""
    from src.apps.plugin.core.sandbox import trusted_internal_imports

    return trusted_internal_imports()


def _owner_and_actor() -> tuple[str, int | None]:
    """返回当前插件归属与最终用户身份。"""
    with _trusted_host_imports():
        from src.apps.plugin.core.invocation import get_current_invocation

    invocation = get_current_invocation()
    owner = str(invocation.target_plugin_id or "") if invocation is not None else ""
    return owner, get_actor_user_id(default=None)


def _decision(payload: Mapping[str, object]) -> BusinessApprovalDecision:
    """把宿主返回映射为冻结决策。"""
    status = str(payload.get("status") or payload.get("decision") or "").lower()
    if status in {"approved", "granted", "allow", "allowed"}:
        status = _STATUS_APPROVED
    elif status in {"denied", "rejected", "reject", "deny", "expired", "cancelled"}:
        status = _STATUS_DENIED
    elif status not in {_STATUS_PENDING, _STATUS_UNAVAILABLE}:
        status = _STATUS_UNAVAILABLE
    return BusinessApprovalDecision(
        approval_id=str(payload.get("approval_id") or ""),
        status=status,
        source_status=str(payload.get("source_status") or ""),
        resolution_note=str(payload.get("resolution_note") or ""),
        reason=str(payload.get("reason") or ""),
        resolved_by_user_id=int(payload.get("resolved_by_user_id") or 0),
        requester_user_id=int(payload.get("requester_user_id") or 0),
        operation=str(payload.get("operation") or ""),
        resource_id=str(payload.get("resource_id") or ""),
        pending_context=(
            dict(payload.get("pending_context"))
            if isinstance(payload.get("pending_context"), Mapping)
            else {}
        ),
    )


def request(request: BusinessApprovalRequest) -> BusinessApprovalDecision:
    """发起或复用一条业务审批。"""
    if not isinstance(request, BusinessApprovalRequest):
        raise TypeError("request 必须是 BusinessApprovalRequest")
    owner, actor = _owner_and_actor()
    if actor is None:
        if int(request.requester_user_id) != 0:
            return BusinessApprovalDecision(
                approval_id="",
                status=_STATUS_UNAVAILABLE,
                reason="后台插件不能冒用用户身份发起审批",
            )
    elif int(actor) != int(request.requester_user_id):
        raise PermissionError("审批请求者与当前用户不一致")
    context = dict(request.pending_context)
    if _OWNER_CONTEXT_KEY in context:
        raise ValueError("审批归属不允许由插件提供")
    with _trusted_host_imports():
        from src.apps.plugin.guard_delegation import request_plugin_operation_approval

    try:
        payload = request_plugin_operation_approval(
            owner_plugin_id=owner,
            requester_user_id=int(request.requester_user_id),
            operation=str(request.operation),
            resource_id=str(request.resource_id),
            reason=str(request.reason or request.operation),
            context=context,
            idempotency_token=str(request.idempotency_token or ""),
            kind=str(request.kind),
            risk=str(request.risk or "medium"),
        )
    except (PluginConflictError, PluginPermissionError):
        raise
    except Exception as exc:
        return BusinessApprovalDecision(
            approval_id="",
            status=_STATUS_UNAVAILABLE,
            reason=str(exc),
        )
    return _decision(payload)


def status(approval_id: str, *, any_requester: bool = False) -> BusinessApprovalDecision:
    """查询业务审批状态；``any_requester`` 仅用于审批人读取他人请求。"""
    if not approval_id:
        return BusinessApprovalDecision(
            approval_id="",
            status=_STATUS_UNAVAILABLE,
            reason="approval_id required",
        )
    owner, actor = _owner_and_actor()
    if any_requester:
        if actor is None:
            return BusinessApprovalDecision(
                approval_id=str(approval_id),
                status=_STATUS_UNAVAILABLE,
                reason="读取他人审批需要最终用户身份",
            )
        access: dict[str, object] = {
            "actor_user_id": int(actor),
            "any_requester": True,
        }
    elif actor is None:
        # 后台插件只能读自己创建的自动化审批，由宿主校验 automation_ref。
        access = {"worker_plugin_id": owner}
    else:
        access = {"requester_user_id": int(actor)}
    with _trusted_host_imports():
        from src.apps.plugin.guard_delegation import get_plugin_operation_decision

    try:
        payload = get_plugin_operation_decision(
            approval_id=str(approval_id),
            owner_plugin_id=owner,
            **access,
        )
    except Exception as exc:
        return BusinessApprovalDecision(
            approval_id=str(approval_id),
            status=_STATUS_UNAVAILABLE,
            reason=str(exc),
        )
    return _decision(payload)


def decide(
    approval_id: str,
    *,
    approved: bool,
    note: str = "",
    step_up_token: str = "",
    step_up_method: str = "totp",
) -> BusinessApprovalDecision:
    """以当前最终用户身份批准或拒绝一条业务审批。"""
    if type(approved) is not bool:
        raise TypeError("approved 必须是 bool")
    owner, actor = _owner_and_actor()
    if actor is None:
        return BusinessApprovalDecision(
            approval_id=str(approval_id),
            status=_STATUS_UNAVAILABLE,
            reason="审批决定需要最终用户身份",
        )
    with _trusted_host_imports():
        from src.apps.plugin.guard_delegation import decide_plugin_operation_approval

    payload = decide_plugin_operation_approval(
        approval_id=str(approval_id),
        owner_plugin_id=owner,
        user_id=int(actor),
        approved=bool(approved),
        note=str(note or ""),
        step_up_token=str(step_up_token or ""),
        step_up_method=str(step_up_method or ""),
    )
    return _decision(payload)


#: 模块函数在类方法内被同名方法遮蔽，这里保留显式别名。
request_fn = request
status_fn = status
decide_fn = decide


class BusinessApprovalClient:
    """绑定当前插件调用的业务审批客户端。"""

    def request(self, request: BusinessApprovalRequest) -> BusinessApprovalDecision:
        """发起或复用业务审批。"""
        return request_fn(request)

    def status(self, approval_id: str, *, any_requester: bool = False) -> BusinessApprovalDecision:
        """查询业务审批状态。"""
        return status_fn(approval_id, any_requester=any_requester)

    def decide(
        self,
        approval_id: str,
        *,
        approved: bool,
        note: str = "",
        step_up_token: str = "",
        step_up_method: str = "totp",
    ) -> BusinessApprovalDecision:
        """以当前用户身份批准或拒绝业务审批。"""
        return decide_fn(
            approval_id,
            approved=approved,
            note=note,
            step_up_token=step_up_token,
            step_up_method=step_up_method,
        )


__all__ = [
    "BusinessApprovalClient",
    "BusinessApprovalDecision",
    "BusinessApprovalRequest",
    "decide",
    "request",
    "status",
]
