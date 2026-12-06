from datetime import datetime, timedelta, timezone as datetime_timezone

from django.test import TestCase
from django.utils import timezone
from unittest.mock import patch

from src.apps.core.approval.models import ApprovalRequest, ApprovalReviewer, ApprovalStatus
from src.apps.core.approval.services.approval_service import ApprovalService


class ApprovalServiceDateTimeTests(TestCase):
    def test_request_dictionary_uses_rfc3339_for_all_datetime_fields(self):
        instant = datetime(2026, 7, 14, 0, 0, tzinfo=datetime_timezone.utc)
        request = ApprovalRequest.objects.create(
            subject_type="test.operation",
            subject_id="subject-1",
            requester_id=1,
            created_at=instant,
            resolved_at=instant,
            resumed_at=instant,
        )

        data = ApprovalService()._request_to_dict(request)

        for field in ("created_at", "resolved_at", "resumed_at"):
            self.assertEqual(data[field], instant.isoformat())


class ApprovalWorkflowTests(TestCase):
    def _service(self) -> ApprovalService:
        service = ApprovalService()
        service.resolver.resolve_reviewer_ids = lambda requester_id: [2]
        return service

    def test_create_request_serializes_non_prefetched_instance(self):
        request = self._service().create_request(
            requester_id=1,
            subject_type="test.operation",
            subject_id="resource-1",
        )

        self.assertEqual(request["status"], ApprovalStatus.PENDING)
        self.assertEqual(request["reviewers"], [])

    def test_unassigned_reviewer_cannot_read_request_detail(self):
        request = ApprovalRequest.objects.create(
            subject_type="test.operation",
            subject_id="resource-1",
            requester_id=1,
        )
        ApprovalReviewer.objects.create(request=request, reviewer_id=2)

        detail = ApprovalService().get_request_detail_for_reviewer(str(request.uuid), reviewer_id=3)

        self.assertIsNone(detail)

    def test_self_approval_requires_step_up_when_policy_snapshot_allows_it(self):
        request = ApprovalRequest.objects.create(
            subject_type="test.emergency_operation",
            subject_id="resource-1",
            requester_id=1,
            self_approval_allowed=True,
            requires_step_up=True,
        )
        ApprovalReviewer.objects.create(request=request, reviewer_id=1)

        with self.assertRaisesRegex(PermissionError, "二次验证"):
            ApprovalService().approve(str(request.uuid), reviewer_id=1)

        result = ApprovalService().approve(
            str(request.uuid), reviewer_id=1, step_up_verified=True
        )
        self.assertEqual(result["status"], ApprovalStatus.APPROVED)

    def test_execution_task_uuid_reuses_the_original_request(self):
        service = self._service()
        first = service.create_request(
            requester_id=1,
            subject_type="test.operation",
            subject_id="resource-1",
            execution_task_uuid="operation-1",
        )
        second = service.create_request(
            requester_id=1,
            subject_type="test.operation",
            subject_id="resource-1",
            execution_task_uuid="operation-1",
        )

        self.assertEqual(first["uuid"], second["uuid"])
        self.assertEqual(ApprovalRequest.objects.filter(execution_task_uuid="operation-1").count(), 1)

    @patch("src.apps.setting.entity.Config.config")
    def test_solo_owner_policy_requires_step_up_and_small_team_keeps_independent_reviewer(self, config_factory):
        from types import SimpleNamespace
        from src.apps.core.approval.services.policy import ApprovalPolicyResolver

        config_factory.return_value = SimpleNamespace(
            approval=SimpleNamespace(operating_mode="small_team")
        )
        small_team = ApprovalPolicyResolver().resolve(
            requested_reviewers=2, allow_solo_owner=True
        )
        self.assertEqual(small_team.required_reviewers, 1)
        self.assertFalse(small_team.self_approval_allowed)

        config_factory.return_value = SimpleNamespace(
            approval=SimpleNamespace(operating_mode="solo_owner")
        )
        solo_owner = ApprovalPolicyResolver().resolve(
            requested_reviewers=2, allow_solo_owner=True
        )
        self.assertTrue(solo_owner.self_approval_allowed)
        self.assertTrue(solo_owner.requires_step_up)

    @patch("src.apps.auth.services.two_factor.get_two_factor_state")
    def test_emergency_step_up_rejects_unbound_two_factor_account(self, state):
        from types import SimpleNamespace
        from src.apps.core.approval.views import _verify_emergency_step_up

        state.return_value = {"enabled": True, "bound": False}
        request = SimpleNamespace(user=SimpleNamespace(id=1))

        self.assertFalse(_verify_emergency_step_up(request, "123456", "totp"))


class SoloOwnerApprovalFlowTests(TestCase):
    def _set_operating_mode(self, mode: str) -> None:
        from src.apps.setting.models import Settings

        Settings.objects.update_or_create(
            key="approval.operating_mode",
            defaults={"value": mode},
        )

    def test_policy_reads_persisted_settings_and_applies_to_single_reviewer_ops(self):
        from src.apps.core.approval.services.policy import (
            ApprovalPolicyResolver,
            get_approval_operating_mode,
        )

        self._set_operating_mode("solo_owner")
        self.assertEqual(get_approval_operating_mode(), "solo_owner")

        single = ApprovalPolicyResolver().resolve(requested_reviewers=1, allow_solo_owner=True)
        self.assertEqual(single.required_reviewers, 1)
        self.assertTrue(single.self_approval_allowed)
        self.assertFalse(single.requires_step_up)
        self.assertTrue(single.auto_approve)

    def test_solo_owner_auto_approves_without_other_reviewers_and_skips_callback_replay(self):
        from src.apps.user_manager.models import User
        from src.plugin_sdk.services import approval as approval_sdk

        owner = User.objects.create(
            userName="solo-owner-sdk",
            password="x",
            passwordSalt="solo-owner-sdk-salt",
        )
        self._set_operating_mode("solo_owner")
        decision = approval_sdk.request_decision(
            operation="resource.delete.project",
            resource_id="proj-100",
            requester_user_id=owner.id,
            reason="删除项目资源",
            pending_context={"project_id": "proj-100"},
            idempotency_token="solo-delete-proj-100",
        )
        self.assertEqual(decision["decision"], "approved")
        self.assertTrue(decision["approval_id"])

        replayed = approval_sdk.request_decision(
            operation="resource.delete.project",
            resource_id="proj-100",
            requester_user_id=owner.id,
            reason="删除项目资源",
            pending_context={"project_id": "proj-100"},
            idempotency_token="solo-delete-proj-100",
        )
        self.assertEqual(replayed["approval_id"], decision["approval_id"])
        self.assertEqual(replayed["decision"], "approved")

        stored = ApprovalRequest.objects.get(uuid=decision["approval_id"])
        self.assertEqual(stored.status, ApprovalStatus.APPROVED)
        self.assertEqual(stored.resolved_by_id, owner.id)
        self.assertIsNotNone(stored.resumed_at)
        self.assertEqual(approval_sdk.list_approved_unresumed(subject_types=["resource.delete.project"]), [])

    def test_solo_owner_rule_hook_returns_immediate_approval(self):
        from src.apps.core.approval.hooks import check_approval_required

        self._set_operating_mode("solo_owner")
        result = check_approval_required({
            "shell": "rm -rf /tmp/nonexistent-test",
            "requester_id": 7,
            "subject_type": "cluster_command",
            "subject_id": "task-solo-1",
            "execution_task_uuid": "task-solo-1",
        })
        self.assertTrue(result["approved"])
        self.assertFalse(result["requires_approval"])

    def test_solo_owner_can_see_and_resolve_legacy_pending_request(self):
        legacy = ApprovalRequest.objects.create(
            subject_type="resource.delete.project",
            subject_id="proj-legacy",
            requester_id=7,
            required_reviewers=1,
            self_approval_allowed=False,
        )
        ApprovalReviewer.objects.create(request=legacy, reviewer_id=999)

        self._set_operating_mode("solo_owner")
        svc = ApprovalService()
        pending = svc.get_pending_requests(reviewer_id=7)
        self.assertEqual([item["uuid"] for item in pending], [str(legacy.uuid)])
        self.assertTrue(pending[0]["step_up_allows_unbound"])
        self.assertIsNotNone(svc.get_request_detail_for_reviewer(str(legacy.uuid), 7))

        with self.captureOnCommitCallbacks(execute=False):
            approved = svc.approve(str(legacy.uuid), reviewer_id=7, note="个人确认")
        self.assertEqual(approved["status"], ApprovalStatus.APPROVED)

    @patch("src.apps.auth.services.two_factor.verify_two_factor", return_value=False)
    @patch("src.apps.auth.services.two_factor.get_two_factor_state")
    def test_solo_owner_emergency_step_up_allows_unbound_but_verifies_when_bound(self, state, verify):
        from types import SimpleNamespace
        from src.apps.core.approval.views import _verify_emergency_step_up

        self._set_operating_mode("solo_owner")
        request = SimpleNamespace(user=SimpleNamespace(id=7))

        state.return_value = {"enabled": False, "bound": False}
        self.assertTrue(_verify_emergency_step_up(request, "", ""))
        verify.assert_not_called()

        state.return_value = {"enabled": True, "bound": True}
        self.assertFalse(_verify_emergency_step_up(request, "000000", "totp"))
        verify.assert_called_once()
