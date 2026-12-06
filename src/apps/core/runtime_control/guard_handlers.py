"""Runtime Host 强制释放的 Guard 处理函数。"""
from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass

from src.apps.core.guard.contracts import (
    ExecuteContext,
    ExecuteResult,
    GuardKindSpec,
    InvalidationVerdict,
    PreviewBundle,
    Risk,
    ScopeRef,
    Summary,
    TerminalContext,
)


@dataclass(frozen=True)
class HostForceReleasePayload:
    """Runtime Host 强制释放 payload。"""

    operation_id: str
    host_id: str
    host_instance_id: str
    reason: str


class HostForceReleaseGuard:
    """Runtime Host 强制释放受控操作。"""

    def resolve_scope(self, payload: Mapping[str, object]) -> ScopeRef | None:
        """强制释放属于系统级操作。"""
        return ScopeRef(kind="system", id="runtime")

    def preview(self, payload: Mapping[str, object], risk: Risk) -> PreviewBundle:
        """展示待释放的主机。"""
        host_id = str(payload.get("host_id") or "")
        reason = str(payload.get("reason") or "")
        return PreviewBundle(blocks=(Summary(text=f"强制释放 Runtime Host {host_id}：{reason}"),))

    def summary(self, payload: Mapping[str, object]) -> str:
        """生成纯文本摘要。"""
        return f"强制释放 Runtime Host：{payload.get('host_id')}"[:160]

    def execute(self, ctx: ExecuteContext) -> ExecuteResult:
        """执行已批准的强制释放。"""
        from src.apps.core.runtime_control.host_recovery import (
            RuntimeHostRecoveryService,
        )
        from src.apps.core.runtime_control.models import RuntimeHostRecoveryOperation

        operation_id = str(ctx.payload.get("operation_id") or "")
        operation = RuntimeHostRecoveryOperation.objects.filter(id=operation_id).first()
        if operation is None:
            return ExecuteResult(ok=False, status="failed", detail={"error": "operation_not_found"})
        if operation.requested_by_user_id is None:
            return ExecuteResult(ok=False, status="failed", detail={"error": "missing_requester"})
        if ctx.actor.user_id is None or int(operation.requested_by_user_id) != ctx.actor.user_id:
            return ExecuteResult(ok=False, status="failed", detail={"error": "actor_mismatch"})
        RuntimeHostRecoveryService(gateway_client=object()).execute_force_release(
            operation_id=operation_id,
            actor_user_id=int(operation.requested_by_user_id),
        )
        return ExecuteResult(ok=True, accepted=False, status="succeeded")

    def invalidation(self, payload: Mapping[str, object]) -> InvalidationVerdict:
        """操作已结束时失效。"""
        from src.apps.core.runtime_control.models import RuntimeHostRecoveryOperation

        operation_id = str(payload.get("operation_id") or "")
        operation = RuntimeHostRecoveryOperation.objects.filter(id=operation_id).first()
        if operation is None:
            return InvalidationVerdict(valid=False, reason="operation_not_found")
        if operation.state != "pending_approval":
            return InvalidationVerdict(valid=False, reason=f"operation_{operation.state}")
        return InvalidationVerdict(valid=True)

    def on_terminal(self, ctx: TerminalContext) -> None:
        """拒绝或取消时把等待中的操作收敛为失败。"""
        from src.apps.core.runtime_control.models import RuntimeHostRecoveryOperation

        operation_id = str(ctx.payload.get("operation_id") or "")
        RuntimeHostRecoveryOperation.objects.filter(
            id=operation_id,
            state="pending_approval",
        ).update(state="failed", error_code="guard_rejected")

    def revise(self, old_payload: Mapping[str, object], new_payload: Mapping[str, object]) -> None:
        """强制释放不可修订。"""
        raise ValueError("Runtime Host 强制释放不支持修订")

    def undo(self, ctx) -> None:
        """强制释放不可撤销。"""
        raise ValueError("Runtime Host 强制释放不支持撤销")


def build_host_force_release_kind() -> GuardKindSpec:
    """返回 Runtime Host 强制释放的受控操作类型声明。"""
    return GuardKindSpec(
        id="runtime.host.force_release",
        owner="runtime",
        label_key="guard.kinds.hostForceRelease",
        payload_schema=HostForceReleasePayload,
        base_risk=Risk.CRITICAL,
        scope_kind="system",
        assessors=(),
        grant_match_fields=("host_id", "host_instance_id"),
        revisable=False,
        undoable=False,
        async_capable=True,
        interactive_capable=True,
        handlers=HostForceReleaseGuard,
    )
