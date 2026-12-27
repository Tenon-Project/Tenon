"""Guard 入口 preflight/confirm/consume/report_result 路径测试。"""
from __future__ import annotations

from dataclasses import dataclass
from datetime import timedelta

import pytest
from django.utils import timezone

from src.apps.core.guard.contracts import (
    ActorKind,
    GuardActor,
    GuardDenied,
    GuardIntent,
    GuardKindSpec,
    Outcome,
    ReceiptInvalid,
    Risk,
)
from src.apps.core.guard.models import GuardConfirmation
from src.apps.core.guard.registry import build_registry
from src.apps.core.guard.services.entry import GuardEntry
from src.apps.user_manager.models import User


@dataclass(frozen=True)
class _Payload:
    """测试 payload。"""

    name: str


class _Handlers:
    """最小类型处理函数。"""

    def summary(self, payload):
        """返回带 payload 名称的操作摘要。"""
        return f"操作 {payload.get('name')}"

    def execute(self, context):
        """空执行占位。"""
        return None


def _registry() -> tuple[object, GuardKindSpec]:
    """构建仅含 demo.confirm 类型的注册表及对应 kind spec。"""
    kind = GuardKindSpec(
        id="demo.confirm",
        owner="guard",
        label_key="guard.kinds.demo",
        payload_schema=_Payload,
        base_risk=Risk.HIGH,
        scope_kind="system",
        assessors=(),
        grant_match_fields=(),
        handlers=_Handlers,
    )
    return build_registry([kind]), kind


def _user() -> User:
    """创建测试用普通用户。"""
    return User.objects.create(
        userName="guard-entry-user",
        password="x",
        passwordSalt="guard-entry-user",
        disable=False,
    )


@pytest.mark.django_db
def test_preflight_confirm_then_receipt_is_single_use() -> None:
    """个人预设高危：预检返回确认挑战，正确短语+二次验证签发单次回执。"""
    registry, _kind = _registry()
    user = _user()
    actor = GuardActor(kind=ActorKind.USER, user_id=int(user.pk))
    entry = GuardEntry(registry)
    intent = GuardIntent(kind_id="demo.confirm", payload={"name": "demo-name"})

    preflight = entry.preflight(intent, actor)
    assert preflight.outcome is Outcome.CONFIRM
    assert preflight.challenge_id
    assert preflight.step_up_required is True

    with pytest.raises(GuardDenied):
        entry.confirm(
            preflight.challenge_id,
            actor_user_id=int(user.pk),
            phrase="wrong",
            step_up_method="totp",
        )

    receipt = entry.confirm(
        preflight.challenge_id,
        actor_user_id=int(user.pk),
        phrase="demo-name",
        step_up_method="totp",
    )
    GuardConfirmation.objects.filter(id=preflight.challenge_id).update(
        cooldown_until=timezone.now() - timedelta(seconds=1)
    )
    consumed = entry.consume_receipt(
        receipt.token,
        kind_id="demo.confirm",
        payload={"name": "demo-name"},
        user_id=int(user.pk),
    )
    assert consumed.guard_id == receipt.guard_id
    with pytest.raises(ReceiptInvalid):
        entry.consume_receipt(
            receipt.token,
            kind_id="demo.confirm",
            payload={"name": "demo-name"},
            user_id=int(user.pk),
        )


@pytest.mark.django_db
def test_cancelled_confirmation_cannot_be_confirmed() -> None:
    """取消后的确认单不能再确认，状态查询保持 cancelled。"""
    registry, _kind = _registry()
    user = _user()
    actor = GuardActor(kind=ActorKind.USER, user_id=int(user.pk))
    entry = GuardEntry(registry)
    preflight = entry.preflight(
        GuardIntent(kind_id="demo.confirm", payload={"name": "cancel-me"}),
        actor,
    )
    entry.cancel_confirmation(preflight.challenge_id, int(user.pk))
    with pytest.raises(GuardDenied):
        entry.confirm(
            preflight.challenge_id,
            actor_user_id=int(user.pk),
            phrase="cancel-me",
            step_up_method="totp",
        )
    status = entry.get_status(preflight.challenge_id)
    assert status.status == "cancelled"


@pytest.mark.django_db
def test_report_result_is_terminal_idempotent() -> None:
    """执行结果只允许从可回报状态写入一次终态。"""
    user = _user()
    confirmation = GuardConfirmation.objects.create(
        kind_id="demo.confirm",
        actor_kind=ActorKind.USER.value,
        actor_user_id=int(user.pk),
        owner_user_id=int(user.pk),
        scope_kind="system",
        scope_id="demo",
        risk=int(Risk.HIGH),
        strength="click",
        payload={"name": "reported"},
        payload_hash="a" * 64,
        status="dispatched",
        mode="async",
        summary="reported",
    )
    entry = GuardEntry()
    assert entry.report_result(str(confirmation.id), ok=True) == "succeeded"
    assert entry.report_result(str(confirmation.id), ok=False) == "succeeded"
    confirmation.refresh_from_db()
    assert confirmation.status == "succeeded"

    with pytest.raises(GuardDenied):
        entry.get_status("00000000-0000-0000-0000-000000000000")
