"""撤销的 Guard 派生操作。

撤销本身也是一次受控操作：类型为 ``<原 kind>.undo``，风险与原操作相同，
经确认/审批后由 outbox 调用原类型的 ``undo()``。派生类型不进入 module
manifest，由注册表在查找时从原类型显式派生（原类型必须声明 ``undoable``）。
"""
from __future__ import annotations

import uuid as _uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Protocol

from src.apps.core.guard.contracts import (
    ExecuteContext,
    ExecuteResult,
    GuardKindSpec,
    Headline,
    ImpactBlock,
    ImpactFactor,
    InvalidationVerdict,
    PreviewBundle,
    Risk,
    ScopeRef,
    Summary,
    TerminalContext,
    UndoContext,
)


class UndoCapableHandlers(Protocol):
    """声明 undo() 的类型处理函数最小契约。"""

    def undo(self, ctx: UndoContext) -> object:
        """执行撤销。"""
        ...


@dataclass(frozen=True)
class UndoPayload:
    """撤销操作 payload：指向原确认/审批单及其修订版本。"""

    undo_of: str
    revision: int = 0

    def __post_init__(self) -> None:
        """校验 undo_of 为合法 UUID。"""
        try:
            _uuid.UUID(str(self.undo_of or "").strip())
        except (TypeError, ValueError, AttributeError) as exc:
            raise ValueError("undo_of 必须是合法 UUID") from exc


def load_original(undo_of: str):
    """按标识加载原确认或审批单。"""
    from src.apps.core.guard.models import GuardConfirmation, GuardRequest

    try:
        parsed_id = _uuid.UUID(str(undo_of or "").strip())
    except (TypeError, ValueError, AttributeError):
        return None
    confirmation = GuardConfirmation.objects.filter(id=parsed_id).first()
    if confirmation is not None:
        return confirmation
    return GuardRequest.objects.filter(id=parsed_id).first()


def _original_scope(row) -> ScopeRef | None:
    """从原记录提取资源范围引用，范围字段不全时返回 None。"""
    if not row.scope_kind or not row.scope_id:
        return None
    return ScopeRef(kind=row.scope_kind, id=row.scope_id)


class DerivedUndoHandlers:
    """把撤销执行委托给原类型的 handlers。"""

    def __init__(self, base_kind: GuardKindSpec, base_handlers: UndoCapableHandlers) -> None:
        """保存原类型声明与其处理函数，供撤销执行委托。"""
        self._base_kind = base_kind
        self._base_handlers = base_handlers

    def resolve_scope(self, payload: Mapping[str, object]) -> ScopeRef | None:
        """沿用原确认/审批单的资源范围。"""
        row = load_original(str(payload.get("undo_of") or ""))
        return _original_scope(row) if row is not None else None

    def preview(self, payload: Mapping[str, object], risk) -> PreviewBundle:
        """展示被撤销操作的摘要与影响评估。"""
        from src.apps.core.guard.preview_schema import sanitize_preview_bundle

        row = load_original(str(payload.get("undo_of") or ""))
        orig_summary = str(row.summary or "") if row is not None else ""
        parsed_risk = Risk.parse(risk)
        summary_text = (
            f"撤销：{orig_summary}"
            if orig_summary
            else f"撤销操作：{self._base_kind.id}"
        )
        bundle = PreviewBundle(
            version=2,
            headline=Headline(
                action="undo",
                object_kind="operation",
                count=1,
                object_label=(
                    orig_summary[:120] if orig_summary else self._base_kind.id
                ),
            ),
            blocks=(
                Summary(text=summary_text[:200]),
                ImpactBlock(
                    reversible=False,
                    factors=(
                        ImpactFactor(
                            label_key="guard.impact.undo_operation",
                            risk=parsed_risk,
                            detail=f"将撤销原操作（{self._base_kind.id}），撤销执行后不可再次撤销",
                        ),
                    ),
                ),
            ),
        )
        sanitized = sanitize_preview_bundle(bundle)
        return sanitized if sanitized is not None else bundle

    def summary(self, payload: Mapping[str, object]) -> str:
        """生成纯文本摘要。"""
        row = load_original(str(payload.get("undo_of") or ""))
        summary = row.summary if row is not None else ""
        return f"撤销：{summary}"[:160]

    def execute(self, ctx: ExecuteContext) -> ExecuteResult:
        """调用原类型的 undo，并把结果写回原记录。"""
        row = load_original(str(ctx.payload.get("undo_of") or ""))
        if row is None:
            return ExecuteResult(ok=False, status="failed", detail={"error": "original_not_found"})
        try:
            self._base_handlers.undo(
                UndoContext(
                    guard_id=str(row.id),
                    revision=int(row.revision),
                    kind_id=self._base_kind.id,
                    payload=dict(row.payload or {}),
                    actor=ctx.actor,
                )
            )
        except Exception as exc:  # noqa: BLE001 - undo 失败需收敛原记录
            self._set_undo_status(row, "failed")
            return ExecuteResult(
                ok=False,
                status="failed",
                detail={"error": f"{type(exc).__name__}: {exc}"[:200]},
            )
        self._set_undo_status(row, "succeeded")
        return ExecuteResult(ok=True, status="succeeded")

    def invalidation(self, payload: Mapping[str, object]) -> InvalidationVerdict:
        """原记录必须仍处于可撤销终态且尚未撤销。"""
        from src.apps.core.guard.models import GuardConfirmation

        row = load_original(str(payload.get("undo_of") or ""))
        if row is None:
            return InvalidationVerdict(valid=False, reason="original_not_found")
        if str(row.status) not in {"succeeded", "dispatched"}:
            return InvalidationVerdict(valid=False, reason=f"original_{row.status}")
        undo_status = row.undo_status if isinstance(row, GuardConfirmation) else ""
        if undo_status == "succeeded":
            return InvalidationVerdict(valid=False, reason="already_undone")
        return InvalidationVerdict(valid=True)

    def on_terminal(self, ctx: TerminalContext) -> None:
        """撤销被拒/取消/失败时释放原记录上的撤销占位。"""
        row = load_original(str(ctx.payload.get("undo_of") or ""))
        if row is None:
            return
        if ctx.status == "failed":
            self._set_undo_status(row, "failed")
        elif ctx.status in {
            "rejected",
            "cancelled",
            "expired",
            "invalidated",
            "errored",
            "withdrawn",
        }:
            self._set_undo_status(row, "cancelled")

    def revise(self, old_payload: Mapping[str, object], new_payload: Mapping[str, object]) -> None:
        """撤销不可修订。"""
        raise ValueError("撤销操作不支持修订")

    def undo(self, ctx) -> None:
        """撤销操作自身不可再撤销。"""
        raise ValueError("撤销操作不支持再次撤销")

    @staticmethod
    def _set_undo_status(row, status: str) -> None:
        """写回原确认的 undo_status（审批单无该列则跳过）。"""
        from src.apps.core.guard.models import GuardConfirmation

        if not isinstance(row, GuardConfirmation):
            return
        GuardConfirmation.objects.filter(id=row.id).update(undo_status=status)


def build_derived_undo_kind(
    base_kind: GuardKindSpec,
    base_handlers: UndoCapableHandlers,
) -> GuardKindSpec:
    """由原类型派生撤销类型声明。"""
    return GuardKindSpec(
        id=f"{base_kind.id}.undo",
        owner=base_kind.owner,
        label_key=base_kind.label_key,
        payload_schema=UndoPayload,
        base_risk=base_kind.base_risk,
        scope_kind=base_kind.scope_kind,
        assessors=(),
        grant_match_fields=("undo_of",),
        revisable=False,
        undoable=False,
        async_capable=True,
        interactive_capable=base_kind.interactive_capable,
        default_policy=base_kind.default_policy,
        handlers=DerivedUndoHandlers(base_kind, base_handlers),
    )


__all__ = ["DerivedUndoHandlers", "UndoPayload", "build_derived_undo_kind", "load_original"]
