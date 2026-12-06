"""文件分发与漂移运行终态回报 Guard 的回归。"""

from __future__ import annotations

import pytest

from src.apps.core.guard.models import GuardConfirmation, GuardRequest
from src.apps.group.drift.services.drift_service import _report_guard_terminal as report_drift
from src.apps.group.file_send.services.file_send_service_v2 import (
    _report_guard_terminal as report_file_send,
)

pytestmark = pytest.mark.django_db(transaction=True)

_HASH = "a" * 64


def test_file_distribution_terminal_reports_guard_request() -> None:
    """文件分发完成后把 Guard 请求收敛为 succeeded。"""
    row = GuardRequest.objects.create(
        kind_id="cluster.file.deploy",
        requester_kind="user",
        requester_user_id=1,
        scope_kind="group",
        scope_id="1",
        risk=2,
        payload={},
        payload_hash=_HASH,
        status="dispatched",
        idempotency_key="file-deploy:task-1",
    )

    report_file_send("task-1", "completed")

    row.refresh_from_db()
    assert row.status == "succeeded"
    assert row.result == {"task_status": "completed"}


def test_file_distribution_partial_is_not_a_guard_failure() -> None:
    """部分成功属于业务终态，不把 Guard 标成 failed。"""
    row = GuardRequest.objects.create(
        kind_id="cluster.file.deploy",
        requester_kind="user",
        requester_user_id=1,
        scope_kind="group",
        scope_id="1",
        risk=2,
        payload={},
        payload_hash=_HASH,
        status="dispatched",
        idempotency_key="file-deploy:task-2",
    )

    report_file_send("task-2", "partial")

    row.refresh_from_db()
    assert row.status == "succeeded"


def test_drift_terminal_reports_guard_confirmation() -> None:
    """漂移运行完成后把 Guard 确认收敛为 succeeded。"""
    row = GuardConfirmation.objects.create(
        kind_id="cluster.drift.remediate",
        actor_kind="user",
        actor_user_id=1,
        owner_user_id=1,
        scope_kind="group",
        scope_id="1",
        risk=2,
        payload={},
        payload_hash=_HASH,
        status="dispatched",
        idempotency_key="drift-run:run-1",
    )

    report_drift("run-1", "completed")

    row.refresh_from_db()
    assert row.status == "succeeded"
    assert row.result == {"run_status": "completed"}


def test_missing_guard_row_is_a_noop() -> None:
    """未经过 Guard 的运行不因回报缺失而报错。"""
    report_file_send("missing-task", "completed")
    report_drift("missing-run", "aborted")
