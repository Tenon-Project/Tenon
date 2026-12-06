"""撤销占位 CAS 与重试幂等键计数测试。"""
from __future__ import annotations

import pytest

from src.apps.core.guard.api.views import (
    _claim_undo_confirmation,
    _undo_retry_count,
)
from src.apps.core.guard.models import GuardConfirmation, GuardRequest

pytestmark = pytest.mark.django_db


def _confirmation(*, status: str = "succeeded", undo_status: str = "") -> GuardConfirmation:
    """构造原确认记录。"""
    return GuardConfirmation.objects.create(
        kind_id="demo.action",
        actor_kind="user",
        actor_user_id=1,
        owner_user_id=1,
        risk=3,
        payload={"name": "x"},
        payload_hash="a" * 64,
        status=status,
        mode="async",
        summary="demo x",
        undo_status=undo_status,
    )


def test_claim_is_atomic_and_allows_retry_after_cancel() -> None:
    """同一确认只能占用一次，撤销终态后可重新占用。"""
    confirmation = _confirmation()

    assert _claim_undo_confirmation(str(confirmation.id)) is True
    confirmation.refresh_from_db()
    assert confirmation.undo_status == "pending"
    assert _claim_undo_confirmation(str(confirmation.id)) is False

    GuardConfirmation.objects.filter(id=confirmation.id).update(
        undo_status="cancelled"
    )
    assert _claim_undo_confirmation(str(confirmation.id)) is True


def test_claim_rejects_non_terminal_confirmation() -> None:
    """未执行完成的确认不能被撤销占用。"""
    confirmation = _confirmation(status="confirmed")

    assert _claim_undo_confirmation(str(confirmation.id)) is False
    confirmation.refresh_from_db()
    assert confirmation.undo_status == ""


def test_retry_count_includes_withdrawn_and_confirmations() -> None:
    """重试计数同时覆盖审批单 withdrawn 与确认单终态。"""
    base_key = "undo:original:1"
    GuardRequest.objects.create(
        kind_id="demo.action.undo",
        requester_kind="user",
        requester_user_id=1,
        risk=3,
        payload={"undo_of": "original", "revision": 1},
        payload_hash="b" * 64,
        policy_snapshot={},
        status="withdrawn",
        summary="withdrawn undo",
        idempotency_key=base_key,
    )
    GuardRequest.objects.create(
        kind_id="demo.action.undo",
        requester_kind="user",
        requester_user_id=1,
        risk=3,
        payload={"undo_of": "original", "revision": 1},
        payload_hash="c" * 64,
        policy_snapshot={},
        status="pending",
        summary="pending undo",
        idempotency_key=f"{base_key}:retry1",
    )
    GuardConfirmation.objects.create(
        kind_id="demo.action.undo",
        actor_kind="user",
        actor_user_id=1,
        risk=3,
        payload={"undo_of": "original", "revision": 1},
        payload_hash="d" * 64,
        status="cancelled",
        mode="async",
        summary="cancelled undo",
        idempotency_key=f"{base_key}:retry2",
    )

    assert _undo_retry_count("demo.action.undo", base_key) == 2
