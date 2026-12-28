"""漂移调度器到期触发测试：间隔判定、并发防重与禁用/空配置跳过。"""
from datetime import timedelta
from unittest.mock import patch

from django.utils import timezone

from src.tests.base import BaseTestCase


class DriftSchedulerTests(BaseTestCase):
    """run_due_drift_profiles 的到期判定与防重触发回归。"""

    def _profile(self, *, name="scheduled-profile", interval_minutes=60, enabled=True):
        """创建带服务探测项的漂移配置。"""
        from src.apps.group.drift.models import DriftProbe, DriftProfile

        profile = DriftProfile.objects.create(
            name=name,
            group=self.create_group(f"group-{name}"),
            enabled=enabled,
            interval_minutes=interval_minutes,
            created_by=self.admin_user,
        )
        DriftProbe.objects.create(
            profile=profile,
            name="service",
            probe_type=DriftProbe.ProbeType.SERVICE_STATUS,
            config={"service_name": "sshd"},
        )
        return profile

    def test_due_profile_is_triggered(self):
        """到期配置被触发：start_run 收到正确 profile 与 actor。"""
        from src.apps.group.drift.scheduler import run_due_drift_profiles

        profile = self._profile(interval_minutes=30)

        with patch("src.apps.group.drift.scheduler.DriftService.start_run") as start_run:
            triggered = run_due_drift_profiles(now=timezone.now())

        self.assertEqual(triggered, 1)
        start_run.assert_called_once()
        self.assertEqual(start_run.call_args.kwargs["profile"], profile)
        self.assertEqual(start_run.call_args.kwargs["actor"], self.admin_user)

    def test_recent_profile_is_not_triggered_before_interval(self):
        """距上次运行不足间隔时不触发。"""
        from src.apps.group.drift.models import DriftRun
        from src.apps.group.drift.scheduler import run_due_drift_profiles

        now = timezone.now()
        profile = self._profile(interval_minutes=60)
        DriftRun.objects.create(
            profile=profile,
            status=DriftRun.Status.COMPLETED,
            total_nodes=0,
            triggered_by=self.admin_user,
            completed_at=now - timedelta(minutes=5),
        )

        with patch("src.apps.group.drift.scheduler.DriftService.start_run") as start_run:
            triggered = run_due_drift_profiles(now=now)

        self.assertEqual(triggered, 0)
        start_run.assert_not_called()

    def test_active_run_prevents_duplicate_trigger(self):
        """存在进行中（COLLECTING）运行时防止重复触发。"""
        from src.apps.group.drift.models import DriftRun
        from src.apps.group.drift.scheduler import run_due_drift_profiles

        profile = self._profile(interval_minutes=1)
        DriftRun.objects.create(
            profile=profile,
            status=DriftRun.Status.COLLECTING,
            total_nodes=1,
            triggered_by=self.admin_user,
        )

        with patch("src.apps.group.drift.scheduler.DriftService.start_run") as start_run:
            triggered = run_due_drift_profiles(now=timezone.now() + timedelta(hours=1))

        self.assertEqual(triggered, 0)
        start_run.assert_not_called()

    def test_disabled_or_empty_profiles_are_not_triggered(self):
        """禁用配置与无探测项的空配置均不触发。"""
        from src.apps.group.drift.models import DriftProfile
        from src.apps.group.drift.scheduler import run_due_drift_profiles

        self._profile(name="disabled", enabled=False)
        DriftProfile.objects.create(
            name="empty",
            group=self.create_group("group-empty"),
            enabled=True,
            interval_minutes=1,
            created_by=self.admin_user,
        )

        with patch("src.apps.group.drift.scheduler.DriftService.start_run") as start_run:
            triggered = run_due_drift_profiles(now=timezone.now() + timedelta(hours=1))

        self.assertEqual(triggered, 0)
        start_run.assert_not_called()
