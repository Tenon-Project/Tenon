"""旧审批归档命令测试。"""
from __future__ import annotations

import uuid

import pytest
from django.core.management import call_command
from django.utils import timezone

from src.apps.core.guard.models import GuardArchiveLegacy

pytestmark = [
    pytest.mark.django_db(transaction=True),
    pytest.mark.usefixtures("legacy_approval_tables"),
]


def test_archive_command_copies_core_approval_without_deleting():
    """归档命令复制旧审批行且不改动旧表。"""
    from src.apps.core.guard.legacy_models import LegacyApprovalRequest as ApprovalRequest

    request = ApprovalRequest.objects.create(
        uuid=uuid.uuid4(),
        subject_type="cluster_command",
        subject_id=str(uuid.uuid4()),
        requester_id=1,
        reason="legacy",
        required_reviewers=1,
        pending_context="{}",
        created_at=timezone.now(),
    )
    call_command("archive_legacy_approvals", verbosity=0)
    archived = GuardArchiveLegacy.objects.get(
        source_table="core_approval_request",
        source_id=str(request.uuid),
    )
    assert archived.payload["subject_type"] == "cluster_command"
    assert ApprovalRequest.objects.filter(uuid=request.uuid).exists()
