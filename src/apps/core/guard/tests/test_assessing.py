"""异步风险评估（assessing）路由收敛测试。"""
from __future__ import annotations

from dataclasses import dataclass
from unittest.mock import patch

import pytest

from src.apps.core.guard.contracts import (
    ActorKind,
    GuardActor,
    GuardIntent,
    GuardKindSpec,
    Risk,
    RiskAssessorSpec,
    RiskFinding,
)
from src.apps.core.guard.models import GuardPolicyOverride, GuardRequest
from src.apps.core.guard.registry import build_registry
from src.apps.core.guard.services.assessing import complete_assessing_request
from src.apps.core.guard.services.entry import GuardEntry
from src.apps.permission_manager.models import (
    GroupPermissionNode,
    PermissionCode,
    PermissionGroup,
    UserGroupMembership,
)
from src.apps.user_manager.models import User


@dataclass(frozen=True)
class _Payload:
    """测试 payload。"""

    name: str


class _Handlers:
    """测试类型处理函数。"""

    def summary(self, payload):
        """生成测试摘要文本。"""
        return f"demo {payload.get('name')}"

    def execute(self, context):
        """测试执行入口，直接返回 None。"""
        return None


def _approval_policy() -> dict[str, object]:
    """构造审批结果策略（单人签核、可破窗、禁止自批）。"""
    return {
        "outcome": "approval",
        "confirm_strength": "click",
        "step_up_required": False,
        "cooldown_seconds": 0,
        "stages": [
            {
                "sources": [{"kind": "permission", "value": "guard.review"}],
                "quorum": "n",
                "required": 1,
            }
        ],
        "degrade": "full",
        "break_glass": True,
        "grantable": False,
        "allow_self_approval": False,
        "transfer": "readonly_ok",
    }


def _reviewer() -> User:
    """创建持有 guard.review 权限的审批人用户。"""
    user = User.objects.create(
        userName="assessing-reviewer",
        password="x",
        passwordSalt="assessing-reviewer",
        disable=False,
    )
    PermissionCode.objects.get_or_create(
        code="guard.review",
        defaults={"module_id": "guard", "active": True},
    )
    group = PermissionGroup.objects.create(
        key="assessing-reviewers",
        name="assessing reviewers",
        weight=100,
    )
    GroupPermissionNode.objects.create(
        group=group,
        node="guard.review",
        context_hash="global",
        value=True,
    )
    UserGroupMembership.objects.create(user=user, group=group)
    return user


@pytest.mark.django_db
def test_async_assessor_defers_then_routes_to_approval() -> None:
    """自动化提交先落 assessing，异步评估后建阶段并发布待办。"""

    async def async_assessor(kind, payload):
        """伪造异步评估器：恒定返回极高风险发现。"""
        return RiskFinding(
            assessor_id="ai",
            risk=Risk.CRITICAL,
            explanation="AI 认为极高风险",
        )

    kind = _Handlers()
    spec = GuardKindSpec(
        id="demo.async",
        owner="guard",
        label_key="guard.kinds.demo",
        payload_schema=_Payload,
        base_risk=Risk.HIGH,
        scope_kind="system",
        assessors=("ai",),
        grant_match_fields=(),
        handlers=kind,
    )
    registry = build_registry(
        [spec],
        risk_assessors=(
            RiskAssessorSpec(
                id="ai",
                owner="guard",
                assessor=async_assessor,
                mode="async",
            ),
        ),
    )
    reviewer = _reviewer()
    for risk in (3, 4):
        GuardPolicyOverride.objects.create(
            kind_id="demo.async",
            risk=risk,
            scope_kind="",
            scope_id="",
            policy=_approval_policy(),
        )
    owner = User.objects.create(
        userName="assessing-owner",
        password="x",
        passwordSalt="assessing-owner",
        disable=False,
    )
    actor = GuardActor(
        kind=ActorKind.AUTOMATION,
        user_id=None,
        automation_ref="demo:1",
        owner_user_id=int(owner.pk),
    )

    with patch(
        "src.apps.core.guard.services.routing.get_preset",
        return_value="small_team",
    ):
        result = GuardEntry(registry).submit(
            GuardIntent(kind_id="demo.async", payload={"name": "x"}),
            actor,
            idempotency_key="demo-async-1",
        )
        assert result.status == "assessing"
        request = GuardRequest.objects.get(id=result.guard_id)
        assert request.status == "assessing"
        assert request.stages.count() == 0

        completed = complete_assessing_request(str(request.id), registry=registry)

    request.refresh_from_db()
    assert completed["status"] == "pending"
    assert request.status == "pending"
    assert request.risk == int(Risk.CRITICAL)
    assert request.stages.count() == 1
    assert request.stages.first().required == 1
    assert reviewer.pk is not None


@pytest.mark.django_db
def test_complete_assessing_missing_request_is_reported() -> None:
    """评估任务找不到请求时返回 missing。"""
    import uuid

    registry = build_registry([])

    assert (
        complete_assessing_request(str(uuid.uuid4()), registry=registry)["status"]
        == "missing"
    )


@pytest.mark.django_db
def test_complete_assessing_skips_non_assessing_request() -> None:
    """非 assessing 状态的请求不重复处理。"""
    request = GuardRequest.objects.create(
        kind_id="demo.async",
        requester_kind=ActorKind.AUTOMATION.value,
        risk=int(Risk.HIGH),
        payload={"name": "x"},
        payload_hash="f" * 64,
        policy_snapshot={},
        status="pending",
        summary="x",
        idempotency_key="assessing-pending",
    )

    result = complete_assessing_request(
        str(request.id), registry=build_registry([])
    )

    assert result["status"] == "pending"
    request.refresh_from_db()
    assert request.status == "pending"


@pytest.mark.django_db
def test_complete_assessing_without_approval_route_marks_errored(monkeypatch) -> None:
    """降级后仍非审批路由的请求收敛为 errored 并发布事件。"""
    from src.apps.core.guard.models import GuardOutbox
    from src.apps.core.guard.services import assessing as assessing_service

    spec = GuardKindSpec(
        id="demo.async",
        owner="guard",
        label_key="guard.kinds.demo",
        payload_schema=_Payload,
        base_risk=Risk.HIGH,
        scope_kind="group",
        assessors=(),
        grant_match_fields=(),
        handlers=_Handlers(),
    )
    registry = build_registry([spec])
    GuardPolicyOverride.objects.create(
        kind_id="demo.async",
        risk=int(Risk.HIGH),
        scope_kind="group",
        scope_id="1",
        policy={**_approval_policy(), "outcome": "confirm"},
    )
    request = GuardRequest.objects.create(
        kind_id="demo.async",
        requester_kind="unknown-actor-kind",
        requester_user_id=1,
        scope_kind="group",
        scope_id="1",
        risk=int(Risk.HIGH),
        payload={"name": "x"},
        payload_hash="e" * 64,
        policy_snapshot={},
        status="assessing",
        summary="x",
        idempotency_key="assessing-no-route",
    )
    events: list[str] = []
    monkeypatch.setattr(
        assessing_service,
        "publish_guard_event",
        lambda event_type, **kwargs: events.append(event_type),
    )

    result = complete_assessing_request(str(request.id), registry=registry)

    request.refresh_from_db()
    assert result["reason"] == "assessing_no_approval_route"
    assert request.status == "errored"
    assert request.invalidation_reason == "assessing_no_approval_route"
    assert events == ["guard.errored"]
    assert GuardOutbox.objects.filter(
        guard_id=request.id, action="terminal"
    ).exists()


@pytest.mark.django_db
def test_assessing_timeout_rolls_back_when_terminal_enqueue_fails(monkeypatch) -> None:
    """终态入队失败时不得留下已 errored 但无收敛任务的请求。"""
    from datetime import timedelta

    from django.utils import timezone

    from src.apps.core.guard import tasks as guard_tasks
    from src.apps.core.guard.services import dispatch

    request = GuardRequest.objects.create(
        kind_id="cluster.command.execute",
        requester_kind=ActorKind.AUTOMATION.value,
        requester_automation_ref="group_task:rollback",
        scope_kind="group",
        scope_id="1",
        risk=int(Risk.HIGH),
        payload={"shell": "echo stale", "group_id": 1},
        payload_hash="c" * 64,
        policy_snapshot={},
        status="assessing",
        summary="stale assessing",
        idempotency_key="assessing-rollback-test",
        created_at=timezone.now() - timedelta(minutes=30),
    )

    def _raise(**kwargs):
        """模拟终态入队抛错，验证回滚行为。"""
        raise RuntimeError("queue down")

    monkeypatch.setattr(dispatch, "enqueue_terminal", _raise)
    with pytest.raises(RuntimeError):
        guard_tasks.run_invalidation_sweep(limit=1, cursor="")

    request.refresh_from_db()
    assert request.status == "assessing"


@pytest.mark.django_db
def test_stale_assessing_request_is_errored_by_sweep() -> None:
    """超过评估超时仍未完成的请求由巡检收敛为 errored。"""
    from datetime import timedelta

    from django.utils import timezone

    from src.apps.core.guard.tasks import run_invalidation_sweep

    request = GuardRequest.objects.create(
        kind_id="cluster.command.execute",
        requester_kind=ActorKind.AUTOMATION.value,
        requester_automation_ref="group_task:stale",
        scope_kind="group",
        scope_id="1",
        risk=int(Risk.HIGH),
        payload={"shell": "echo stale", "group_id": 1},
        payload_hash="c" * 64,
        policy_snapshot={},
        status="assessing",
        summary="stale assessing",
        idempotency_key="assessing-timeout-test",
        created_at=timezone.now() - timedelta(minutes=30),
    )
    run_invalidation_sweep(limit=50, cursor="")
    request.refresh_from_db()
    assert request.status == "errored"
    assert request.invalidation_reason == "assessing_timeout"
