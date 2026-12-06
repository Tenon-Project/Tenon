"""Guard 内核单元测试。"""
from __future__ import annotations

from datetime import timedelta

import pytest

from src.apps.core.guard.canonical import canonical_json, payload_hash
from src.apps.core.guard.contracts import (
    ActorKind,
    ConfirmStrength,
    ExecuteContext,
    ExecuteResult,
    GuardActor,
    GuardDenied,
    GuardIntent,
    GuardKindSpec,
    InvalidationVerdict,
    Outcome,
    PreviewBundle,
    ReceiptInvalid,
    ReviewerSourceRef,
    Risk,
    RiskPolicy,
    ScopeRef,
    StagePolicy,
    Summary,
)
from src.apps.core.guard.models import GuardGrant, GuardOutbox, GuardRequest
from src.apps.core.guard.registry import build_registry
from src.apps.core.guard.services import receipts
from src.apps.core.guard.services.authorize import authorize
from src.apps.core.guard.services.entry import GuardEntry
from src.apps.user_manager.models import User

pytestmark = pytest.mark.django_db


class DemoHandlers:
    """测试用处理函数。"""

    executed: list[ExecuteContext] = []

    def resolve_scope(self, payload):
        """返回 system 范围。"""
        return ScopeRef(kind="system", id="demo")

    def preview(self, payload, risk):
        """返回简单预览。"""
        return PreviewBundle(blocks=(Summary(text=str(payload.get("name") or "")),))

    def summary(self, payload):
        """返回摘要。"""
        return f"demo:{payload.get('name')}"

    def execute(self, ctx):
        """记录执行。"""
        DemoHandlers.executed.append(ctx)
        return ExecuteResult(ok=True, status="done", detail={"ok": True})

    def invalidation(self, payload):
        """始终有效。"""
        return InvalidationVerdict(valid=True)


def _kind(base_risk: Risk = Risk.HIGH) -> GuardKindSpec:
    """构造测试类型。"""
    return GuardKindSpec(
        id="demo.action",
        owner="guard",
        label_key="guard.kinds.demo",
        payload_schema=None,
        base_risk=base_risk,
        scope_kind="system",
        assessors=(),
        grant_match_fields=("name",),
        handlers=DemoHandlers,
    )


def _registry(*, base_risk: Risk = Risk.HIGH):
    """构造测试注册表。"""
    return build_registry([_kind(base_risk)])


def _user(name: str) -> User:
    """创建测试用户。"""
    return User.objects.create(userName=name, password="x", passwordSalt=name, disable=False)


def _actor(user: User) -> GuardActor:
    """构造用户发起者。"""
    return GuardActor(kind=ActorKind.USER, user_id=user.id)


def _intent(name: str = "demo") -> GuardIntent:
    """构造测试意图。"""
    return GuardIntent(
        kind_id="demo.action",
        payload={"name": name},
        idempotency_key="idem-1",
    )


def test_canonical_hash_is_stable_and_order_independent():
    """规范化哈希与键顺序无关，内容变化会改变哈希。"""
    first = canonical_json({"b": 2, "a": [1, 2]})
    second = canonical_json({"a": [1, 2], "b": 2})
    assert first == second
    assert payload_hash({"b": 2, "a": [1, 2]}) == payload_hash({"a": [1, 2], "b": 2})
    assert payload_hash({"a": 1}) != payload_hash({"a": 2})


def test_automation_confirmation_resolves_super_admin_owner(monkeypatch):
    """自动化确认未声明负责人时回落到首个超级管理员。"""
    monkeypatch.setattr(
        "src.apps.core.guard.services.policy.get_preset",
        lambda: "personal",
    )
    monkeypatch.setattr(
        "src.apps.core.guard.services.routing.get_preset",
        lambda: "personal",
    )
    from src.apps.core.guard.models import GuardConfirmation
    from src.apps.permission_manager.models import PermissionGroup, UserGroupMembership

    owner = _user("auto_owner_fallback")
    group = PermissionGroup.objects.create(
        key="super_admin",
        name="super_admin",
        weight=1000,
        builtin=True,
    )
    UserGroupMembership.objects.create(user=owner, group=group)
    actor = GuardActor(
        kind=ActorKind.AUTOMATION,
        user_id=None,
        automation_ref="task:ownerless",
    )
    submitted = GuardEntry(_registry()).submit(
        _intent(),
        actor,
        idempotency_key="auto-owner-fallback-1",
    )
    assert submitted.outcome is Outcome.CONFIRM
    confirmation = GuardConfirmation.objects.get(id=submitted.guard_id)
    assert confirmation.owner_user_id == owner.id


def test_preflight_confirm_receipt_once_and_cooldown(monkeypatch):
    """个人预设下高风险需要确认词、二次验证与冷静期，回执只能用一次。"""
    monkeypatch.setattr(
        "src.apps.core.guard.services.policy.get_preset",
        lambda: "personal",
    )
    user = _user("alice")
    entry = GuardEntry(_registry())
    result = entry.preflight(_intent(), _actor(user))
    assert result.outcome == Outcome.CONFIRM
    assert result.confirm_strength == ConfirmStrength.TYPE_PHRASE
    assert result.cooldown_seconds == 10

    with pytest.raises(GuardDenied):
        entry.confirm(result.challenge_id, actor_user_id=user.id, phrase="wrong")
    with pytest.raises(GuardDenied):
        entry.confirm(result.challenge_id, actor_user_id=user.id, phrase="demo")

    receipt = entry.confirm(
        result.challenge_id,
        actor_user_id=user.id,
        phrase="demo",
        step_up_method="totp",
    )
    with pytest.raises(ReceiptInvalid):
        receipts.consume_receipt(
            receipt.token,
            kind_id="demo.action",
            payload={"name": "demo"},
            user_id=user.id,
            now=receipt.issued_at + timedelta(seconds=1),
        )
    later = receipt.issued_at + timedelta(seconds=11)
    consumed = receipts.consume_receipt(
        receipt.token,
        kind_id="demo.action",
        payload={"name": "demo"},
        user_id=user.id,
        now=later,
    )
    assert consumed.guard_id == receipt.guard_id
    with pytest.raises(ReceiptInvalid):
        receipts.consume_receipt(
            receipt.token,
            kind_id="demo.action",
            payload={"name": "demo"},
            user_id=user.id,
            now=later,
        )


def test_authorize_requires_guard_for_confirm(monkeypatch):
    """业务接口无回执且需要确认时抛出 GuardRequired。"""
    from src.apps.core.guard.contracts import GuardRequired

    monkeypatch.setattr(
        "src.apps.core.guard.services.policy.get_preset",
        lambda: "personal",
    )
    monkeypatch.setattr(
        "src.apps.core.guard.services.routing.get_preset",
        lambda: "personal",
    )
    user = _user("authorize_user")
    with pytest.raises(GuardRequired):
        authorize(
            kind_id="cluster.command.execute",
            payload={"shell": "echo hi", "group_id": 1},
            actor=_actor(user),
        )


def test_receipt_rejects_payload_tampering_and_other_user(monkeypatch):
    """回执与 payload、用户绑定，篡改或跨用户使用均失败。"""
    monkeypatch.setattr(
        "src.apps.core.guard.services.policy.get_preset",
        lambda: "personal",
    )
    owner = _user("bob")
    other = _user("carol")
    entry = GuardEntry(_registry())
    result = entry.preflight(_intent(), _actor(owner))
    receipt = entry.confirm(
        result.challenge_id,
        actor_user_id=owner.id,
        phrase="demo",
        step_up_method="totp",
    )
    later = receipt.issued_at + timedelta(seconds=11)
    with pytest.raises(ReceiptInvalid):
        receipts.consume_receipt(
            receipt.token,
            kind_id="demo.action",
            payload={"name": "other"},
            user_id=owner.id,
            now=later,
        )
    with pytest.raises(ReceiptInvalid):
        receipts.consume_receipt(
            receipt.token,
            kind_id="demo.action",
            payload={"name": "demo"},
            user_id=other.id,
            now=later,
        )


def test_low_risk_policy_pass_receipt_is_consumable(monkeypatch):
    """个人预设下 LOW 风险走放行，但仍签发可核销回执。"""
    monkeypatch.setattr(
        "src.apps.core.guard.services.policy.get_preset",
        lambda: "personal",
    )
    user = _user("lowrisk")
    entry = GuardEntry(_registry(base_risk=Risk.LOW))
    result = entry.preflight(_intent(), _actor(user))
    assert result.outcome == Outcome.PASS
    assert result.receipt is not None
    consumed = receipts.consume_receipt(
        result.receipt.token,
        kind_id="demo.action",
        payload={"name": "demo"},
        user_id=user.id,
        now=result.receipt.issued_at + timedelta(seconds=1),
    )
    assert consumed.guard_id == result.receipt.guard_id


def test_expired_receipt_is_rejected(monkeypatch):
    """过期回执不得核销。"""
    monkeypatch.setattr(
        "src.apps.core.guard.services.policy.get_preset",
        lambda: "personal",
    )
    user = _user("expired_receipt")
    entry = GuardEntry(_registry(base_risk=Risk.LOW))
    result = entry.preflight(_intent(), _actor(user))
    assert result.receipt is not None
    with pytest.raises(ReceiptInvalid):
        receipts.consume_receipt(
            result.receipt.token,
            kind_id="demo.action",
            payload={"name": "demo"},
            user_id=user.id,
            now=result.receipt.expires_at + timedelta(seconds=1),
        )


def test_grant_hit_passes_and_once_grant_is_revoked(monkeypatch):
    """一次性预授权命中后放行并立即撤销。"""
    monkeypatch.setattr(
        "src.apps.core.guard.services.policy.get_preset",
        lambda: "personal",
    )
    user = _user("dave")
    grant = GuardGrant.objects.create(
        kind_id="demo.action",
        grantee_user_id=user.id,
        lifetime="once",
        max_risk=int(Risk.CRITICAL),
        issued_via="admin",
    )
    entry = GuardEntry(_registry(base_risk=Risk.MEDIUM))
    result = entry.preflight(_intent(), _actor(user))
    assert result.outcome == Outcome.PASS
    assert result.grant_hit == str(grant.id)
    grant.refresh_from_db()
    assert grant.revoked_at is not None
    assert grant.hit_count == 1


def test_automation_confirmation_dispatches_executor(monkeypatch):
    """自动化确认完成后由 outbox 调用执行器。"""
    monkeypatch.setattr(
        "src.apps.core.guard.services.policy.get_preset",
        lambda: "small_team",
    )
    monkeypatch.setattr(
        "src.apps.core.guard.services.routing.get_preset",
        lambda: "small_team",
    )
    monkeypatch.setattr(
        "src.apps.core.guard.confirm.offline.issue_ticket",
        lambda **kwargs: "ticket-1",
    )
    owner = _user("auto_owner")
    actor = GuardActor(
        kind=ActorKind.AUTOMATION,
        user_id=owner.id,
        automation_ref="task:1",
    )
    registry = _registry()
    entry = GuardEntry(registry)
    submitted = entry.submit(_intent(), actor, idempotency_key="auto-1")
    assert submitted.outcome == Outcome.CONFIRM
    receipt = entry.confirm(
        submitted.guard_id,
        actor_user_id=owner.id,
        phrase="demo",
        step_up_method="totp",
    )
    assert receipt.token

    from src.apps.core.guard.models import GuardOutbox
    from src.apps.core.guard.services import dispatch

    assert GuardOutbox.objects.filter(
        guard_id=submitted.guard_id,
        action="confirm_execute",
    ).exists()
    monkeypatch.setattr(dispatch, "default_guard_registry", lambda: registry)
    DemoHandlers.executed.clear()
    stats = dispatch.dispatch_due(limit=5)
    assert stats["claimed"] == 1
    assert DemoHandlers.executed
    from src.apps.core.guard.models import GuardConfirmation

    confirmation = GuardConfirmation.objects.get(id=submitted.guard_id)
    assert confirmation.status == "succeeded"


def test_cancelled_async_confirmation_is_not_executed(monkeypatch):
    """冷静期内取消的异步确认不得被 outbox 执行。"""
    monkeypatch.setattr(
        "src.apps.core.guard.services.policy.get_preset",
        lambda: "small_team",
    )
    monkeypatch.setattr(
        "src.apps.core.guard.services.routing.get_preset",
        lambda: "small_team",
    )
    monkeypatch.setattr(
        "src.apps.core.guard.confirm.offline.issue_ticket",
        lambda **kwargs: "ticket-cancel",
    )
    owner = _user("auto_cancel")
    actor = GuardActor(
        kind=ActorKind.AUTOMATION,
        user_id=owner.id,
        automation_ref="task:cancel",
    )
    registry = _registry()
    entry = GuardEntry(registry)
    submitted = entry.submit(_intent(), actor, idempotency_key="auto-cancel-1")
    entry.confirm(
        submitted.guard_id,
        actor_user_id=owner.id,
        phrase="demo",
        step_up_method="totp",
    )
    entry.cancel_confirmation(submitted.guard_id, owner.id)

    from src.apps.core.guard.services import dispatch

    monkeypatch.setattr(dispatch, "default_guard_registry", lambda: registry)
    DemoHandlers.executed.clear()
    dispatch.dispatch_due(limit=5)
    assert DemoHandlers.executed == []


def test_standard_preset_approval_vote_and_dispatch(monkeypatch):
    """标准预设下高风险进入团队审批，通过后由 outbox 执行。"""
    monkeypatch.setattr(
        "src.apps.core.guard.services.policy.get_preset",
        lambda: "standard",
    )
    monkeypatch.setattr(
        "src.apps.core.guard.services.routing.get_preset",
        lambda: "standard",
    )
    requester = _user("erin")
    reviewer = _user("frank")
    kind = GuardKindSpec(
        id="demo.action",
        owner="guard",
        label_key="guard.kinds.demo",
        payload_schema=None,
        base_risk=Risk.HIGH,
        scope_kind="system",
        assessors=(),
        grant_match_fields=("name",),
        default_policy={
            Risk.HIGH: RiskPolicy(
                outcome="approval",
                stages=(
                    StagePolicy(
                        sources=(ReviewerSourceRef("user", str(reviewer.id)),),
                        quorum="n",
                        required=1,
                    ),
                ),
            )
        },
        handlers=DemoHandlers,
    )
    registry = build_registry([kind])
    entry = GuardEntry(registry)
    submitted = entry.submit(_intent(), _actor(requester), idempotency_key="approve-1")
    assert submitted.outcome == Outcome.APPROVAL
    assert submitted.status == "pending"

    from src.apps.core.guard.approval import service as approval_service

    vote_result = approval_service.vote(
        submitted.guard_id,
        user_id=reviewer.id,
        decision="approve",
        registry=registry,
    )
    assert vote_result["status"] == "approved"
    request = GuardRequest.objects.get(id=submitted.guard_id)
    assert request.status == "approved"
    assert GuardOutbox.objects.filter(guard_id=request.id, action="execute").exists()

    from src.apps.core.guard.services import dispatch

    monkeypatch.setattr(dispatch, "default_guard_registry", lambda: registry)
    stats = dispatch.dispatch_due(limit=5)
    assert stats["claimed"] == 1
    request.refresh_from_db()
    assert request.status == "succeeded"
    assert DemoHandlers.executed
    assert DemoHandlers.executed[-1].idempotency_key == f"{request.id}:{request.revision}"


def test_reject_and_withdraw_are_terminal(monkeypatch):
    """拒绝与撤回进入终态并清空待办。"""
    monkeypatch.setattr(
        "src.apps.core.guard.services.policy.get_preset",
        lambda: "standard",
    )
    monkeypatch.setattr(
        "src.apps.core.guard.services.routing.get_preset",
        lambda: "standard",
    )
    requester = _user("gina")
    reviewer = _user("henry")
    kind = GuardKindSpec(
        id="demo.action",
        owner="guard",
        label_key="guard.kinds.demo",
        payload_schema=None,
        base_risk=Risk.HIGH,
        scope_kind="system",
        assessors=(),
        grant_match_fields=("name",),
        default_policy={
            Risk.HIGH: RiskPolicy(
                outcome="approval",
                stages=(
                    StagePolicy(
                        sources=(ReviewerSourceRef("user", str(reviewer.id)),),
                        required=1,
                    ),
                ),
            )
        },
        handlers=DemoHandlers,
    )
    registry = build_registry([kind])
    entry = GuardEntry(registry)
    submitted = entry.submit(_intent(), _actor(requester), idempotency_key="reject-1")
    from src.apps.core.guard.approval import service as approval_service

    result = approval_service.vote(
        submitted.guard_id,
        user_id=reviewer.id,
        decision="reject",
        registry=registry,
    )
    assert result["status"] == "rejected"

    second = GuardRequest.objects.create(
        kind_id="demo.action",
        requester_kind="user",
        requester_user_id=requester.id,
        risk=int(Risk.LOW),
        payload={"name": "second"},
        payload_hash=payload_hash({"name": "second"}),
        policy_snapshot={},
        status="pending",
        summary="second",
        idempotency_key="withdraw-1",
    )
    approval_service.withdraw(str(second.id), user_id=requester.id, registry=registry)
    second.refresh_from_db()
    assert second.status == "withdrawn"


def test_scope_serializer_accepts_nested_scope_and_rejects_unknown_fields() -> None:
    """嵌套范围可以正常校验，未知字段仍然失败关闭。"""
    from src.apps.core.guard.api.serializers import ScopeSerializer

    valid = ScopeSerializer(data={
        "kind": "group",
        "id": "42",
        "parent": {"kind": "system", "id": "root"},
    })
    assert valid.is_valid(), valid.errors
    assert valid.validated_data["parent"]["kind"] == "system"

    invalid = ScopeSerializer(data={"kind": "group", "id": "42", "evil": True})
    assert invalid.is_valid() is False
    assert "evil" in invalid.errors


def test_grant_priority_accepts_inherited_parent_scope() -> None:
    """group 预授权必须能覆盖其下 node 范围。"""
    from src.apps.core.guard.models import GuardGrant
    from src.apps.core.guard.services.grants import _priority

    grant = GuardGrant(
        kind_id="demo.action",
        scope_kind="group",
        scope_id="7",
        match_fingerprint="",
    )
    node_scope = ScopeRef(kind="node", id="n-1", parent=ScopeRef(kind="group", id="7"))
    assert _priority(grant, node_scope, "") == 6


def test_explicit_scope_must_match_resolver(monkeypatch):
    """客户端自报范围与 payload 推导范围不一致时拒绝。"""
    from src.apps.core.guard.contracts import GuardDenied, GuardIntent

    monkeypatch.setattr(
        "src.apps.core.guard.services.policy.get_preset",
        lambda: "personal",
    )
    user = _user("scope-mismatch")
    entry = GuardEntry(_registry())
    with pytest.raises(GuardDenied):
        entry.preflight(
            GuardIntent(
                kind_id="demo.action",
                payload={"name": "demo"},
                scope=ScopeRef(kind="system", id="other"),
            ),
            _actor(user),
        )


def test_cancelled_confirmation_receipt_is_rejected(monkeypatch):
    """确认取消后旧回执不得再核销。"""
    from src.apps.core.guard.contracts import GuardDenied, ReceiptInvalid

    monkeypatch.setattr(
        "src.apps.core.guard.services.policy.get_preset",
        lambda: "personal",
    )
    user = _user("cancel-receipt")
    entry = GuardEntry(_registry())
    result = entry.preflight(_intent(), _actor(user))
    receipt = entry.confirm(
        result.challenge_id,
        actor_user_id=user.id,
        phrase="demo",
        step_up_method="totp",
    )
    entry.cancel_confirmation(receipt.guard_id, user.id)
    with pytest.raises(ReceiptInvalid):
        entry.consume_receipt(
            receipt.token,
            kind_id="demo.action",
            payload={"name": "demo"},
            user_id=user.id,
        )


def test_once_grant_cannot_be_consumed_twice() -> None:
    """一次性预授权在行锁内复核撤销状态，第二个请求不得再次命中。"""
    from src.apps.core.guard.contracts import GuardDenied
    from src.apps.core.guard.models import GuardDecisionLog, GuardGrant, GuardGrantHit
    from src.apps.core.guard.services.grants import issue_grant, record_hit

    grant = issue_grant(
        kind_id="demo.action",
        scope=None,
        grantee_user_id=1,
        lifetime="once",
        max_risk=Risk.HIGH,
        issued_by=1,
    )
    log = GuardDecisionLog.objects.create(
        kind_id="demo.action",
        actor_kind="user",
        actor_user_id=1,
        risk=int(Risk.HIGH),
        outcome="pass",
        payload_hash="e" * 64,
    )
    assert record_hit(grant, str(log.id), "e" * 64) is True
    assert record_hit(grant, str(log.id), "e" * 64) is False
    grant.refresh_from_db()
    assert grant.hit_count == 1
    assert GuardGrantHit.objects.filter(grant=grant).count() == 1
