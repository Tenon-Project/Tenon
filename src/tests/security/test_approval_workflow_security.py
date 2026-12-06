from datetime import timedelta

import pytest
from django.utils import timezone


pytestmark = pytest.mark.django_db


def test_unassigned_reviewer_cannot_read_pending_context():
    from src.apps.core.approval.models import ApprovalRequest, ApprovalReviewer
    from src.apps.core.approval.services.approval_service import ApprovalService

    request = ApprovalRequest.objects.create(
        subject_type="security.operation",
        subject_id="resource-1",
        requester_id=1,
        pending_context='{"secret_ref":"must-not-leak"}',
    )
    ApprovalReviewer.objects.create(request=request, reviewer_id=2)

    assert ApprovalService().get_request_detail_for_reviewer(str(request.uuid), 3) is None


def test_pending_request_without_expiry_can_be_approved_indefinitely():
    """审批挂起后无限等待人工裁决（无自动过期）：指定审批人随时可批准。

    原行为是"过期请求不可被批准"（依赖 expire 调度收敛）；产品裁决废除
    审批自动过期后，合法审批人在任意时间点的决定都应生效，同时保持
    未授权审批人仍不可见的边界（由 test_unassigned_reviewer 用例覆盖）。
    """
    from src.apps.core.approval.models import ApprovalRequest, ApprovalReviewer, ApprovalStatus
    from src.apps.core.approval.services.approval_service import ApprovalService

    request = ApprovalRequest.objects.create(
        subject_type="security.operation",
        subject_id="resource-1",
        requester_id=1,
    )
    reviewer = ApprovalReviewer.objects.create(request=request, reviewer_id=2)

    result = ApprovalService().approve(str(request.uuid), 2)
    reviewer.refresh_from_db()
    assert result["status"] == ApprovalStatus.APPROVED
    assert reviewer.approved is True


def test_standard_mode_keeps_forbidding_self_approval_and_unrelated_solo_reviewers():
    from src.apps.core.approval.models import ApprovalRequest, ApprovalReviewer
    from src.apps.core.approval.services.approval_service import ApprovalService
    from src.apps.setting.models import Settings

    Settings.objects.update_or_create(
        key="approval.operating_mode",
        defaults={"value": "standard"},
    )
    request = ApprovalRequest.objects.create(
        subject_type="resource.delete.project",
        subject_id="proj-sec-1",
        requester_id=1,
        self_approval_allowed=False,
    )
    ApprovalReviewer.objects.create(request=request, reviewer_id=2)

    svc = ApprovalService()
    with pytest.raises(PermissionError, match="不能是请求者本人"):
        svc.approve(str(request.uuid), 1)
    assert svc.get_pending_requests(reviewer_id=1) == []

    Settings.objects.update_or_create(
        key="approval.operating_mode",
        defaults={"value": "solo_owner"},
    )
    with pytest.raises(PermissionError, match="不是该审批请求的审批人"):
        svc.approve(str(request.uuid), 99)
    assert svc.get_request_detail_for_reviewer(str(request.uuid), 99) is None


def test_solo_owner_keeps_delegated_operation_pending_and_checks_step_up_modes():
    from types import SimpleNamespace
    from unittest.mock import patch

    from src.apps.core.approval.models import ApprovalStatus
    from src.apps.core.approval.plugin_services import request_execution
    from src.apps.core.approval.views import _verify_emergency_step_up
    from src.apps.core.plugin_services import PluginInvocationIdentity
    from src.apps.setting.models import Settings
    from src.apps.user_manager.models import User
    from src.plugin_sdk.system.approval_execution import (
        ApprovalExecutionRequest,
        canonical_hook_payload,
    )

    owner = User.objects.create(
        userName="solo-sec-owner",
        password="x",
        passwordSalt="solo-sec-salt",
    )
    other = User.objects.create(
        userName="solo-sec-other",
        password="x",
        passwordSalt="solo-sec-other-salt",
    )
    Settings.objects.update_or_create(
        key="approval.operating_mode",
        defaults={"value": "solo_owner"},
    )

    identity = PluginInvocationIdentity(
        caller_plugin_id="sample-agent",
        final_user_id=owner.id,
        project_ids=(),
        invocation_id="inv-solo-sec-1",
        source="http",
    )
    result = request_execution(
        identity,
        ApprovalExecutionRequest(
            run_id="run-solo-1",
            tool_call_id="call-solo-1",
            tool_name="sample_delete",
            target_plugin_id="sample-target",
            hook_name="agent.tool",
            operation_id="instance.delete",
            hook_payload_json=canonical_hook_payload({
                "operation_id": "instance.delete",
                "args": {"id": "inst-1"},
            }),
            system_service="resource_ops",
            system_operation="instance.delete",
            requires_step_up=False,
        ),
    )
    assert result.status == ApprovalStatus.PENDING

    req = SimpleNamespace(user=owner)
    with (
        patch("src.apps.auth.services.two_factor.get_two_factor_state", return_value={"enabled": False, "bound": False}),
        patch("src.apps.auth.services.two_factor.verify_two_factor", return_value=False) as verify_mock,
    ):
        assert _verify_emergency_step_up(req, "", "") is True
        verify_mock.assert_not_called()

        Settings.objects.update_or_create(
            key="approval.operating_mode",
            defaults={"value": "standard"},
        )
        assert _verify_emergency_step_up(req, "", "") is False

    Settings.objects.update_or_create(
        key="approval.operating_mode",
        defaults={"value": "solo_owner"},
    )
    with (
        patch("src.apps.auth.services.two_factor.get_two_factor_state", return_value={"enabled": True, "bound": True}),
        patch("src.apps.auth.services.two_factor.verify_two_factor", return_value=False) as verify_bound,
    ):
        assert _verify_emergency_step_up(SimpleNamespace(user=other), "000000", "totp") is False
        verify_bound.assert_called_once()
