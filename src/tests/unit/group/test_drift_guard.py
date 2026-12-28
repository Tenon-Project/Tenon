"""漂移检测接入 Guard 的测试。"""
from __future__ import annotations

from types import SimpleNamespace
from unittest.mock import patch

import pytest

from src.apps.group.drift.guard_handlers import DriftRunGuard
from src.apps.group.drift.models import DriftProfile, DriftRun
from src.tests.base import BaseTestCase

pytestmark = pytest.mark.django_db


class DriftGuardTests(BaseTestCase):
    """漂移检测 Guard 处理器的放行与失效判定。"""

    def test_guard_execute_resumes_waiting_run(self):
        """Guard 通过后把等待中的漂移运行恢复为 pending 并入队。"""
        group = self.create_group("drift-guard-group")
        profile = DriftProfile.objects.create(
            name="drift-guard-profile",
            group=group,
            created_by=self.admin_user,
        )
        run = DriftRun.objects.create(
            profile=profile,
            status=DriftRun.Status.WAITING_GUARD,
            total_nodes=1,
            expected_nodes_snapshot=["node-1"],
            triggered_by=self.admin_user,
        )
        ctx = SimpleNamespace(
            guard_id="00000000-0000-0000-0000-000000000099",
            payload={"run_uuid": str(run.uuid)},
        )

        with patch("src.apps.workers.task_queue.TaskQueue.enqueue") as enqueue:
            result = DriftRunGuard().execute(ctx)

        run.refresh_from_db()
        assert result.ok is True
        assert run.status == DriftRun.Status.PENDING
        assert enqueue.call_args.kwargs["queue"] == "drift"

    def test_invalidation_rejects_finished_run(self):
        """已结束的漂移运行不再具备审批有效性。"""
        group = self.create_group("drift-guard-invalid-group")
        profile = DriftProfile.objects.create(
            name="drift-guard-invalid-profile",
            group=group,
            created_by=self.admin_user,
        )
        run = DriftRun.objects.create(
            profile=profile,
            status=DriftRun.Status.COMPLETED,
            total_nodes=1,
            expected_nodes_snapshot=["node-1"],
            triggered_by=self.admin_user,
        )

        verdict = DriftRunGuard().invalidation({"run_uuid": str(run.uuid)})

        assert verdict.valid is False
        assert "run_completed" in verdict.reason
