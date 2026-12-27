"""撤销的派生 Guard 操作测试。"""
from __future__ import annotations

from dataclasses import dataclass

import pytest

from src.apps.core.guard.contracts import (
    ExecuteContext,
    GuardActor,
    ActorKind,
    GuardKindSpec,
    Risk,
    TerminalContext,
    UndoContext,
)
from src.apps.core.guard.models import GuardConfirmation
from src.apps.core.guard.registry import GuardRegistryError, build_registry
from src.apps.core.guard.services.undo import build_derived_undo_kind


@dataclass(frozen=True)
class _Payload:
    """测试用原操作 payload。"""

    name: str


class _Handlers:
    """记录 undo 调用的原类型处理函数。"""

    def __init__(self) -> None:
        """初始化 undo 调用记录列表。"""
        self.calls: list[tuple[str, int]] = []

    def summary(self, payload):
        """生成测试摘要文本。"""
        return f"demo {payload.get('name')}"

    def execute(self, context):
        """测试执行入口，直接返回 None。"""
        return None

    def undo(self, ctx: UndoContext):
        """记录 guard_id 与 revision 后返回 None。"""
        self.calls.append((ctx.guard_id, ctx.revision))
        return None


def _kind(handlers: _Handlers) -> GuardKindSpec:
    """构造声明了 undoable 的测试类型规格。"""
    return GuardKindSpec(
        id="demo.action",
        owner="guard",
        label_key="guard.kinds.demo",
        payload_schema=_Payload,
        base_risk=Risk.HIGH,
        scope_kind="system",
        assessors=(),
        grant_match_fields=(),
        undoable=True,
        handlers=handlers,
    )


@pytest.mark.django_db
def test_derived_undo_kind_delegates_to_base_handlers() -> None:
    """``<kind>.undo`` 由注册表派生并调用原类型 undo。"""
    handlers = _Handlers()
    registry = build_registry([_kind(handlers)])
    derived = registry.get_kind("demo.action.undo")
    assert derived.id == "demo.action.undo"
    assert derived.base_risk == Risk.HIGH
    assert derived.undoable is False

    confirmation = GuardConfirmation.objects.create(
        kind_id="demo.action",
        actor_kind=ActorKind.USER.value,
        actor_user_id=1,
        owner_user_id=1,
        scope_kind="system",
        scope_id="demo",
        risk=int(Risk.HIGH),
        strength="click",
        payload={"name": "x"},
        payload_hash="a" * 64,
        status="succeeded",
        mode="async",
        summary="demo x",
        revision=3,
    )
    derived_handlers = registry.handlers_for(derived)
    result = derived_handlers.execute(
        ExecuteContext(
            guard_id=str(confirmation.id),
            revision=1,
            kind_id="demo.action.undo",
            payload={"undo_of": str(confirmation.id), "revision": 1},
            payload_hash="b" * 64,
            actor=GuardActor(kind=ActorKind.USER, user_id=1),
            approved_by=(),
            idempotency_key="undo:1",
        )
    )
    assert result.ok is True
    assert handlers.calls == [(str(confirmation.id), 3)]
    confirmation.refresh_from_db()
    assert confirmation.undo_status == "succeeded"


@pytest.mark.django_db
def test_derived_undo_invalidation_rejects_second_undo() -> None:
    """已撤销或状态不符的原记录不再允许撤销。"""
    handlers = _Handlers()
    registry = build_registry([_kind(handlers)])
    derived = registry.get_kind("demo.action.undo")
    invalidation = registry.handlers_for(derived).invalidation

    confirmation = GuardConfirmation.objects.create(
        kind_id="demo.action",
        actor_kind=ActorKind.USER.value,
        actor_user_id=1,
        owner_user_id=1,
        scope_kind="system",
        scope_id="demo",
        risk=int(Risk.HIGH),
        strength="click",
        payload={"name": "x"},
        payload_hash="a" * 64,
        status="succeeded",
        mode="async",
        summary="demo x",
    )
    payload = {"undo_of": str(confirmation.id), "revision": 1}
    assert invalidation(payload).valid is True

    confirmation.undo_status = "succeeded"
    confirmation.save(update_fields=["undo_status"])
    verdict = invalidation(payload)
    assert verdict.valid is False
    assert verdict.reason == "already_undone"

    confirmation.status = "pending"
    confirmation.undo_status = ""
    confirmation.save(update_fields=["status", "undo_status"])
    verdict = invalidation(payload)
    assert verdict.valid is False
    assert verdict.reason == "original_pending"


def test_derived_undo_requires_undoable_base() -> None:
    """未声明 undoable 的原类型不能派生撤销类型。"""
    kind = _kind(_Handlers())
    kind = GuardKindSpec(
        id=kind.id,
        owner=kind.owner,
        label_key=kind.label_key,
        payload_schema=kind.payload_schema,
        base_risk=kind.base_risk,
        scope_kind=kind.scope_kind,
        assessors=kind.assessors,
        grant_match_fields=kind.grant_match_fields,
        undoable=False,
        handlers=kind.handlers,
    )
    registry = build_registry([kind])
    with pytest.raises(GuardRegistryError):
        registry.get_kind("demo.action.undo")


def test_build_derived_undo_kind_copies_risk_and_policy() -> None:
    """派生类型沿用原类型的风险与默认策略。"""
    handlers = _Handlers()
    base = _kind(handlers)
    derived = build_derived_undo_kind(base, handlers)
    assert derived.id == "demo.action.undo"
    assert derived.base_risk == base.base_risk
    assert derived.default_policy == base.default_policy


@pytest.mark.django_db
def test_derived_undo_missing_original_and_unsupported_actions() -> None:
    """原记录缺失时执行/失效/终态收敛均安全返回，修订与再次撤销被拒绝。"""
    handlers = _Handlers()
    registry = build_registry([_kind(handlers)])
    derived = registry.get_kind("demo.action.undo")
    undo_handlers = registry.handlers_for(derived)
    payload = {"undo_of": "00000000-0000-0000-0000-000000000000", "revision": 1}

    result = undo_handlers.execute(
        ExecuteContext(
            guard_id="00000000-0000-0000-0000-000000000000",
            revision=1,
            kind_id="demo.action.undo",
            payload=payload,
            payload_hash="b" * 64,
            actor=GuardActor(kind=ActorKind.USER, user_id=1),
            approved_by=(),
            idempotency_key="undo:missing",
        )
    )
    assert result.ok is False
    assert dict(result.detail)["error"] == "original_not_found"
    assert undo_handlers.invalidation(payload).reason == "original_not_found"
    undo_handlers.on_terminal(
        TerminalContext(
            guard_id="00000000-0000-0000-0000-000000000000",
            kind_id="demo.action.undo",
            status="rejected",
            reason="rejected",
            payload=payload,
            actor=GuardActor(kind=ActorKind.USER, user_id=1),
        )
    )
    with pytest.raises(ValueError):
        undo_handlers.revise(payload, payload)
    with pytest.raises(ValueError):
        undo_handlers.undo(None)


@pytest.mark.django_db
def test_derived_undo_terminal_releases_pending_flag() -> None:
    """撤销被拒/失败时回写原确认的 undo_status，允许用户重新发起。"""
    handlers = _Handlers()
    registry = build_registry([_kind(handlers)])
    derived = registry.get_kind("demo.action.undo")
    undo_handlers = registry.handlers_for(derived)
    confirmation = GuardConfirmation.objects.create(
        kind_id="demo.action",
        actor_kind=ActorKind.USER.value,
        actor_user_id=1,
        owner_user_id=1,
        scope_kind="system",
        scope_id="demo",
        risk=int(Risk.HIGH),
        strength="click",
        payload={"name": "x"},
        payload_hash="a" * 64,
        status="succeeded",
        mode="async",
        summary="demo x",
        undo_status="pending",
    )
    payload = {"undo_of": str(confirmation.id), "revision": 1}
    undo_handlers.on_terminal(
        TerminalContext(
            guard_id="00000000-0000-0000-0000-000000000000",
            kind_id="demo.action.undo",
            status="rejected",
            reason="rejected",
            payload=payload,
            actor=GuardActor(kind=ActorKind.USER, user_id=1),
        )
    )
    confirmation.refresh_from_db()
    assert confirmation.undo_status == "cancelled"

    GuardConfirmation.objects.filter(id=confirmation.id).update(undo_status="pending")
    undo_handlers.on_terminal(
        TerminalContext(
            guard_id="00000000-0000-0000-0000-000000000000",
            kind_id="demo.action.undo",
            status="withdrawn",
            reason="withdrawn",
            payload=payload,
            actor=GuardActor(kind=ActorKind.USER, user_id=1),
        )
    )
    confirmation.refresh_from_db()
    assert confirmation.undo_status == "cancelled"
