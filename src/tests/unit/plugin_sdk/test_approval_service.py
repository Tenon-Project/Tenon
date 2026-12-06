from __future__ import annotations

import json

import pytest


pytestmark = pytest.mark.django_db


def test_approval_sdk_lists_and_marks_approved_unresumed_requests():
    from src.apps.core.approval.models import ApprovalRequest, ApprovalStatus, DangerLevel
    from src.plugin_sdk.services import approval

    request = ApprovalRequest.objects.create(
        subject_type="sample.submit_task",
        subject_id="project-1",
        requester_id=1,
        status=ApprovalStatus.APPROVED,
        reason="agent write",
        danger_level=DangerLevel.MEDIUM,
        pending_context=json.dumps(
            {
                "operation": "sample.submit_task",
                "args": {"project_id": "project-1"},
                "actor_context": {"user_id": 1},
            },
            ensure_ascii=False,
        ),
    )
    ApprovalRequest.objects.create(
        subject_type="sample.cancel_task",
        subject_id="job-1",
        requester_id=1,
        status=ApprovalStatus.PENDING,
        reason="pending",
        danger_level=DangerLevel.MEDIUM,
    )

    rows = approval.list_approved_unresumed(subject_types=("sample.submit_task",))

    assert [row["approval_id"] for row in rows] == [str(request.uuid)]
    assert rows[0]["decision"] == "approved"
    assert rows[0]["pending_context"]["operation"] == "sample.submit_task"

    assert approval.mark_resumed(str(request.uuid)) is True
    assert approval.mark_resumed(str(request.uuid)) is False
    assert approval.list_approved_unresumed(subject_types=("sample.submit_task",)) == []
