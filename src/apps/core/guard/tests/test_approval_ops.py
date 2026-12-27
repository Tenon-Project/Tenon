"""团队审批操作集测试。"""
from __future__ import annotations

import uuid
from datetime import timedelta

import pytest
from django.utils import timezone

from src.apps.core.guard.approval import service as approval_service
from src.apps.core.guard.approval.inbox import rebuild_stage_index
from src.apps.core.guard.contracts import (
    GuardDenied,
    GuardKindSpec,
    PreviewBundle,
    ReviewerSourceRef,
    Risk,
    RiskPolicy,
    ScopeProviderSpec,
    StagePolicy,
    Summary,
)
from src.apps.core.guard.models import GuardOutbox, GuardRequest, GuardStage
from src.apps.core.guard.registry import build_registry
from src.apps.core.guard.scopes import system_viewers
from src.apps.core.guard.services.policy import policy_to_dict
from src.apps.permission_manager.models import (
    GroupPermissionNode,
    PermissionGroup,
    UserGroupMembership,
)
from src.apps.user_manager.models import User

pytestmark = pytest.mark.django_db


class OpsHandlers:
    """可修订类型的测试处理函数。"""

    def summary(self, payload):
        """摘要。"""
        return f"ops:{payload.get('name')}"

    def preview(self, payload, risk):
        """预览。"""
        return PreviewBundle(blocks=(Summary(text=str(payload.get("name") or "")),))

    def execute(self, ctx):
        """执行。"""
        from src.apps.core.guard.contracts import ExecuteResult

        return ExecuteResult(ok=True, status="done")

    def revise(self, old_payload, new_payload):
        """修订校验。"""
        if not new_payload.get("name"):
            raise ValueError("name required")


def _user(name: str) -> User:
    """创建用户。"""
    return User.objects.create(userName=name, password="x", passwordSalt=name, disable=False)


def _grant_permission(user: User, code: str) -> None:
    """给用户授予权限码。"""
    group = PermissionGroup.objects.create(
        key=f"guard-ops-{user.id}",
        name=f"guard-ops-{user.id}",
        weight=100,
        builtin=False,
    )
    GroupPermissionNode.objects.create(group=group, node=code, value=True)
    UserGroupMembership.objects.create(user=user, group=group)


def _super_admin(user: User) -> None:
    """给用户授予超级管理员组。"""
    group = PermissionGroup.objects.create(
        key="super_admin",
        name="super_admin",
        weight=1000,
        builtin=True,
    )
    UserGroupMembership.objects.create(user=user, group=group)


def _registry() -> object:
    """构造带可修订类型的注册表。"""
    kind = GuardKindSpec(
        id="demo.action",
        owner="guard",
        label_key="guard.kinds.demo",
        payload_schema=None,
        base_risk=Risk.HIGH,
        scope_kind="system",
        assessors=(),
        grant_match_fields=("name",),
        revisable=True,
        handlers=OpsHandlers,
    )
    return build_registry(
        [kind],
        scope_providers=(
            ScopeProviderSpec(
                kind="system",
                owner="guard",
                reviewers=None,
                viewers=system_viewers,
            ),
        ),
    )


def _request(
    requester: User,
    *reviewers: User,
    risk: Risk = Risk.HIGH,
    allow_self_approval: bool = False,
    step_up_required: bool = False,
    escalate_after_hours: int | None = None,
    escalate_to: tuple[ReviewerSourceRef, ...] = (),
) -> GuardRequest:
    """创建审批请求与活动阶段。"""
    policy = RiskPolicy(
        outcome="approval",
        allow_self_approval=allow_self_approval,
        step_up_required=step_up_required,
        escalate_after_hours=escalate_after_hours,
        escalate_to=escalate_to,
        stages=(
            StagePolicy(
                sources=tuple(
                    ReviewerSourceRef("user", str(item.id)) for item in reviewers
                ),
                required=1,
            ),
        ),
    )
    request = GuardRequest.objects.create(
        kind_id="demo.action",
        requester_kind="user",
        requester_user_id=requester.id,
        scope_kind="system",
        scope_id="demo",
        risk=int(risk),
        payload={"name": "v1"},
        payload_hash="a" * 64,
        policy_snapshot=policy_to_dict(policy),
        status="pending",
        summary="v1",
        idempotency_key=f"ops-{uuid.uuid4()}",
    )
    stage = GuardStage.objects.create(
        request=request,
        revision=1,
        index=0,
        quorum="n",
        required=1,
        sources=[{"kind": "user", "value": str(item.id)} for item in reviewers],
        status="active",
        activated_at=timezone.now(),
    )
    rebuild_stage_index(stage)
    return request


def test_vote_requires_step_up_when_policy_snapshot_demands_it():
    """非 CRITICAL 风险只要策略快照要求二次验证，投票也必须二次验证。"""
    requester = _user("ops_req_stepup")
    reviewer = _user("ops_rev_stepup")
    _grant_permission(reviewer, "guard.center.access")
    request = _request(requester, reviewer, risk=Risk.MEDIUM, step_up_required=True)
    registry = _registry()

    with pytest.raises(GuardDenied):
        approval_service.vote(
            str(request.id),
            user_id=reviewer.id,
            decision="approve",
            registry=registry,
        )

    result = approval_service.vote(
        str(request.id),
        user_id=reviewer.id,
        decision="approve",
        step_up_method="totp",
        registry=registry,
    )
    assert result["status"] == "approved"


def test_transfer_disables_transferor_and_allows_target():
    """转交后原审批人失效，新审批人可以投票。"""
    requester = _user("ops_req_1")
    reviewer = _user("ops_rev_1")
    target = _user("ops_target_1")
    _grant_permission(target, "guard.center.access")
    request = _request(requester, reviewer)
    registry = _registry()

    approval_service.transfer(
        str(request.id),
        user_id=reviewer.id,
        to_user_id=target.id,
        registry=registry,
    )
    with pytest.raises(GuardDenied):
        approval_service.vote(
            str(request.id),
            user_id=reviewer.id,
            decision="approve",
            registry=registry,
        )
    result = approval_service.vote(
        str(request.id),
        user_id=target.id,
        decision="approve",
        registry=registry,
    )
    assert result["status"] == "approved"


def test_cosign_adds_required_voter():
    """加签后必须额外一人通过。"""
    requester = _user("ops_req_2")
    reviewer = _user("ops_rev_2")
    cosigner = _user("ops_cosign_2")
    request = _request(requester, reviewer)
    registry = _registry()

    approval_service.cosign(
        str(request.id),
        user_id=reviewer.id,
        target_user_id=cosigner.id,
        registry=registry,
    )
    first = approval_service.vote(
        str(request.id),
        user_id=reviewer.id,
        decision="approve",
        registry=registry,
    )
    assert first["status"] == "pending"
    second = approval_service.vote(
        str(request.id),
        user_id=cosigner.id,
        decision="approve",
        registry=registry,
    )
    assert second["status"] == "approved"


def test_revise_creates_new_revision_and_resets_stages():
    """驳回修订生成新修订版并重置阶段。"""
    requester = _user("ops_req_3")
    reviewer = _user("ops_rev_3")
    request = _request(requester, reviewer)
    registry = _registry()

    approval_service.vote(
        str(request.id),
        user_id=reviewer.id,
        decision="changes",
        registry=registry,
    )
    request.refresh_from_db()
    assert request.status == "changes_requested"

    approval_service.revise(
        str(request.id),
        user_id=requester.id,
        payload={"name": "v2"},
        registry=registry,
    )
    request.refresh_from_db()
    assert request.revision == 2
    assert request.status == "pending"
    assert request.stages.filter(revision=2, status="active").exists()


def test_break_glass_requires_super_admin_and_records_actor():
    """紧急审批只能由超管发起并记录发起人。"""
    requester = _user("ops_req_4")
    reviewer = _user("ops_rev_4")
    admin = _user("ops_admin_4")
    _super_admin(admin)
    request = _request(requester, reviewer)

    with pytest.raises(GuardDenied):
        approval_service.break_glass(
            str(request.id),
            user_id=requester.id,
            reason="emergency",
            step_up_method="totp",
            registry=_registry(),
        )
    approval_service.break_glass(
        str(request.id),
        user_id=admin.id,
        reason="emergency",
        step_up_method="totp",
        registry=_registry(),
    )
    request.refresh_from_db()
    assert request.status == "approved"
    assert request.break_glass_by == admin.id
    assert GuardOutbox.objects.filter(guard_id=request.id, action="execute").exists()


def test_withdraw_only_requester():
    """非发起人不能撤回。"""
    requester = _user("ops_req_5")
    reviewer = _user("ops_rev_5")
    request = _request(requester, reviewer)
    with pytest.raises(GuardDenied):
        approval_service.withdraw(str(request.id), user_id=reviewer.id)
    assert (
        approval_service.withdraw(
            str(request.id),
            user_id=requester.id,
            registry=_registry(),
        )["status"]
        == "withdrawn"
    )


def test_self_approval_policy_allows_requester_vote():
    """策略显式允许自审时，发起人进入候选并可以投票。"""
    requester = _user("ops_self_req")
    request = _request(
        requester,
        requester,
        allow_self_approval=True,
    )
    result = approval_service.vote(
        str(request.id),
        user_id=requester.id,
        decision="approve",
        registry=_registry(),
    )
    assert result["status"] == "approved"


def test_batch_vote_approves_same_kind_and_risk(monkeypatch):
    """同类型同风险批量投票逐条返回结果。"""
    requester = _user("ops_batch_req")
    reviewer = _user("ops_batch_rev")
    _grant_permission(reviewer, "guard.center.access")
    first = _request(requester, reviewer)
    second = _request(requester, reviewer)
    monkeypatch.setattr(approval_service, "default_guard_registry", _registry)

    results = approval_service.batch_vote(
        request_ids=(str(first.id), str(second.id)),
        user_id=reviewer.id,
        decision="approve",
    )
    assert [item["status"] for item in results] == ["approved", "approved"]


def test_batch_vote_rejects_mixed_risk(monkeypatch):
    """不同风险等级不能放在同一批。"""
    requester = _user("ops_batch_mixed_req")
    reviewer = _user("ops_batch_mixed_rev")
    _grant_permission(reviewer, "guard.center.access")
    first = _request(requester, reviewer, risk=Risk.HIGH)
    second = _request(requester, reviewer, risk=Risk.MEDIUM)
    monkeypatch.setattr(approval_service, "default_guard_registry", _registry)

    with pytest.raises(GuardDenied):
        approval_service.batch_vote(
            request_ids=(str(first.id), str(second.id)),
            user_id=reviewer.id,
            decision="approve",
        )


def test_escalation_sweep_appends_configured_source(monkeypatch):
    """超时未处理的阶段追加策略声明的升级来源。"""
    from src.apps.core.guard import tasks

    requester = _user("ops_esc_req")
    reviewer = _user("ops_esc_rev")
    admin = _user("ops_esc_admin")
    _super_admin(admin)
    request = _request(
        requester,
        reviewer,
        escalate_after_hours=1,
        escalate_to=(ReviewerSourceRef("role", "super_admin"),),
    )
    stage = request.stages.get(revision=1, index=0)
    stage.activated_at = timezone.now() - timedelta(hours=3)
    stage.save(update_fields=["activated_at"])
    monkeypatch.setattr(tasks, "default_guard_registry", _registry)

    result = tasks.run_escalation_sweep()

    assert result["escalated"] == 1
    stage.refresh_from_db()
    assert {"kind": "role", "value": "super_admin"} in stage.sources


def test_nudge_rate_limited(monkeypatch):
    """催办在同一窗口内只能成功一次。"""
    requester = _user("ops_nudge_req")
    reviewer = _user("ops_nudge_rev")
    request = _request(requester, reviewer)
    monkeypatch.setattr(approval_service, "default_guard_registry", _registry)

    class FakeCache:
        """用集合模拟缓存 add 的原子去重行为（键存在即返回 False）。"""

        def __init__(self) -> None:
            """初始化空键集合。"""
            self.keys: set[str] = set()

        def add(self, key: str, value: str, timeout: int | None = None) -> bool:
            """模拟缓存 add：键不存在时写入并返回 True，否则返回 False。"""
            if key in self.keys:
                return False
            self.keys.add(key)
            return True

    import django.core.cache as cache_module

    monkeypatch.setattr(cache_module, "cache", FakeCache())
    assert approval_service.nudge(str(request.id), user_id=requester.id)["nudged"] is True
    with pytest.raises(GuardDenied):
        approval_service.nudge(str(request.id), user_id=requester.id)



def test_external_backend_decision_records_vote_and_advances_request() -> None:
    """外部后端回传的批准必须落为 Guard 投票并推进状态。"""
    from src.apps.core.guard.approval import service as approval_service
    from src.apps.core.guard.models import GuardVote
    from src.apps.core.guard.registry import GuardBackendRegistration, build_registry

    requester = _user("backend-requester")
    reviewer = _user("backend-reviewer")
    request = _request(requester, reviewer)
    request.backend_id = "plugin:demo/feishu"
    request.external_ref = "ext-1"
    request.save(update_fields=["backend_id", "external_ref"])
    base = _registry()
    registry = build_registry(
        list(base.kinds.values()),
        scope_providers=list(base.scope_providers.values()),
        backends=(GuardBackendRegistration("plugin:demo/feishu", owner="demo"),),
    )

    result = approval_service.report_backend_decision(
        backend_id="plugin:demo/feishu",
        external_ref="ext-1",
        decision="approve",
        actor_user_id=reviewer.id,
        note="飞书通过",
        plugin_id="demo",
        registry=registry,
    )

    request.refresh_from_db()
    assert result["status"] == "approved"
    vote = GuardVote.objects.get(stage__request=request, user_id=reviewer.id)
    assert vote.decision == "approve"
    assert vote.basis == {"kind": "external_backend", "value": "plugin:demo/feishu"}


def test_external_backend_decision_rejects_foreign_plugin_and_requester() -> None:
    """插件不能代表其他后端，发起人也不能由外部后端代批。"""
    from src.apps.core.guard.approval import service as approval_service
    from src.apps.core.guard.contracts import GuardDenied
    from src.apps.core.guard.registry import GuardBackendRegistration, build_registry

    requester = _user("backend-owner")
    reviewer = _user("backend-other")
    request = _request(requester, reviewer)
    request.backend_id = "plugin:demo/feishu"
    request.external_ref = "ext-2"
    request.save(update_fields=["backend_id", "external_ref"])
    base = _registry()
    registry = build_registry(
        list(base.kinds.values()),
        scope_providers=list(base.scope_providers.values()),
        backends=(GuardBackendRegistration("plugin:demo/feishu", owner="demo"),),
    )
    with pytest.raises(GuardDenied):
        approval_service.report_backend_decision(
            backend_id="plugin:demo/feishu",
            request_id=str(request.id),
            decision="approve",
            actor_user_id=reviewer.id,
            plugin_id="other",
            registry=registry,
        )
    with pytest.raises(GuardDenied):
        approval_service.report_backend_decision(
            backend_id="plugin:demo/feishu",
            request_id=str(request.id),
            decision="approve",
            actor_user_id=requester.id,
            plugin_id="demo",
            registry=registry,
        )


def test_cosigner_must_vote_even_when_quota_met() -> None:
    """加签人未投票时，即使总票数达到门槛也不能通过。"""
    requester = _user("cosign-requester")
    reviewer = _user("cosign-reviewer")
    other = _user("cosign-other")
    cosigner = _user("cosign-target")
    request = _request(requester, reviewer, other)
    registry = _registry()
    approval_service.cosign(
        str(request.id),
        user_id=reviewer.id,
        target_user_id=cosigner.id,
        registry=registry,
    )
    approval_service.vote(
        str(request.id), user_id=reviewer.id, decision="approve", registry=registry,
    )
    result = approval_service.vote(
        str(request.id), user_id=other.id, decision="approve", registry=registry,
    )
    assert result["status"] == "pending"
    approved = approval_service.vote(
        str(request.id), user_id=cosigner.id, decision="approve", registry=registry,
    )
    assert approved["status"] == "approved"
