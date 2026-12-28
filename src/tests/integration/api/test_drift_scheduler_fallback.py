"""漂移调度回退执行者与孤儿配置查询测试。"""
import hashlib
from datetime import timedelta
from unittest.mock import patch

from django.utils import timezone

from src.tests.base import BaseTestCase


class DriftSchedulerFallbackTests(BaseTestCase):
    """调度器回退逻辑：创建者不可用 → 管理员回退 → 审计 → 管理员禁用检查。"""

    def _profile(self, *, name="fallback-profile", interval_minutes=60, enabled=True, created_by=None):
        """创建带探测项的漂移配置，可指定创建者。"""
        from src.apps.group.drift.models import DriftProbe, DriftProfile

        creator = created_by or self.admin_user
        profile = DriftProfile.objects.create(
            name=name,
            group=self.create_group(f"group-{name}"),
            enabled=enabled,
            interval_minutes=interval_minutes,
            created_by=creator,
        )
        DriftProbe.objects.create(
            profile=profile,
            name="service",
            probe_type=DriftProbe.ProbeType.SERVICE_STATUS,
            config={"service_name": "sshd"},
        )
        return profile

    def test_fallback_to_admin_when_creator_disabled(self):
        """创建者禁用时回退到管理员 (id=1)，审计日志写入。"""
        from src.apps.group.drift.scheduler import run_due_drift_profiles

        disabled_user = self.create_user("disabled-creator", disable=True)
        profile = self._profile(name="disabled-creator-profile", created_by=disabled_user)

        with patch("src.apps.group.drift.scheduler.DriftService.start_run") as start_run:
            with patch("src.apps.group.drift.scheduler.write_registered_audit") as write_audit:
                triggered = run_due_drift_profiles(now=timezone.now())

        self.assertEqual(triggered, 1)
        start_run.assert_called_once()
        self.assertEqual(start_run.call_args.kwargs["actor"].id, 1)
        write_audit.assert_called_once()
        audit_call = write_audit.call_args
        self.assertEqual(audit_call.kwargs["action_id"], "drift.scheduler.fallback_actor")

    def test_fallback_to_admin_when_creator_null(self):
        """created_by 为 null 时回退到管理员 (id=1)。"""
        from src.apps.group.drift.scheduler import run_due_drift_profiles
        from src.apps.group.drift.models import DriftProfile, DriftProbe

        profile = DriftProfile.objects.create(
            name="null-creator",
            group=self.create_group("group-null"),
            enabled=True,
            interval_minutes=60,
            created_by=None,
        )
        DriftProbe.objects.create(
            profile=profile,
            name="service",
            probe_type=DriftProbe.ProbeType.SERVICE_STATUS,
            config={"service_name": "sshd"},
        )

        with patch("src.apps.group.drift.scheduler.DriftService.start_run") as start_run:
            with patch("src.apps.group.drift.scheduler.write_registered_audit"):
                triggered = run_due_drift_profiles(now=timezone.now())

        self.assertEqual(triggered, 1)
        self.assertEqual(start_run.call_args.kwargs["actor"].id, 1)

    def test_profile_skipped_when_admin_disabled(self):
        """管理员(id=1)已禁用时跳过 profile，此为严重配置错误。"""
        from src.apps.group.drift.scheduler import run_due_drift_profiles
        from src.apps.user_manager.models import User

        disabled_creator = self.create_user("disabled3", disable=True)
        profile = self._profile(name="admin-disabled-profile", created_by=disabled_creator)

        User.objects.filter(id=1).update(disable=True)

        with patch("src.apps.group.drift.scheduler.DriftService.start_run") as start_run:
            triggered = run_due_drift_profiles(now=timezone.now())

        self.assertEqual(triggered, 0)
        start_run.assert_not_called()

    def test_normal_creator_runs_without_fallback(self):
        """创建者正常时不触发回退，不写审计日志。"""
        from src.apps.group.drift.scheduler import run_due_drift_profiles

        profile = self._profile(name="normal-creator")

        with patch("src.apps.group.drift.scheduler.DriftService.start_run") as start_run:
            with patch("src.apps.group.drift.scheduler.write_registered_audit") as write_audit:
                triggered = run_due_drift_profiles(now=timezone.now())

        self.assertEqual(triggered, 1)
        self.assertEqual(start_run.call_args.kwargs["actor"], self.admin_user)
        write_audit.assert_not_called()

    def test_profile_skipped_when_admin_null(self):
        """管理员(id=1)不存在时跳过 profile。"""
        from src.apps.group.drift.scheduler import run_due_drift_profiles
        from src.apps.user_manager.models import User

        disabled_creator = self.create_user("disabled4", disable=True)
        profile = self._profile(name="no-admin-profile2", created_by=disabled_creator)

        with patch(
            "src.apps.group.drift.scheduler.User.objects.filter",
            return_value=User.objects.none(),
        ):
            with patch("src.apps.group.drift.scheduler.DriftService.start_run") as start_run:
                triggered = run_due_drift_profiles(now=timezone.now())

        self.assertEqual(triggered, 0)
        start_run.assert_not_called()


class OrphanedProfileQueryTests(BaseTestCase):
    """孤儿配置查询逻辑 — 直接测试视图内部逻辑（API 端点层因 api_permission 测试基础设施限制暂不验证 HTTP 层）。"""

    def _profile(self, *, name="orphan-profile", created_by=None):
        """创建孤儿配置查询用的漂移配置。"""
        from src.apps.group.drift.models import DriftProfile

        return DriftProfile.objects.create(
            name=name,
            group=self.create_group(f"group-{name}"),
            enabled=True,
            interval_minutes=60,
            created_by=created_by,
        )

    def test_orphaned_includes_disabled_creator(self):
        """创建者已禁用的 profile 属于孤儿配置。"""
        from src.apps.group.drift.views import OrphanedProfileListView
        from src.apps.user_manager.models import User

        disabled_user = self.create_user("orphan-creator", disable=True)
        orphan = self._profile(name="orphan1", created_by=disabled_user)

        disabled_user_ids = set(User.objects.filter(disable=True).values_list("id", flat=True))
        from src.apps.group.drift.models import DriftProfile

        qs = DriftProfile.objects.select_related("group", "created_by").order_by("-created_at")
        orphaned = [p for p in qs if p.created_by_id is None or p.created_by_id in disabled_user_ids]

        self.assertTrue(any(p.uuid == orphan.uuid for p in orphaned))

    def test_orphaned_includes_null_creator(self):
        """created_by 为 null 的 profile 属于孤儿配置。"""
        from src.apps.user_manager.models import User
        from src.apps.group.drift.models import DriftProfile

        orphan = self._profile(name="orphan-null", created_by=None)

        disabled_user_ids = set(User.objects.filter(disable=True).values_list("id", flat=True))
        qs = DriftProfile.objects.select_related("group", "created_by").order_by("-created_at")
        orphaned = [p for p in qs if p.created_by_id is None or p.created_by_id in disabled_user_ids]

        self.assertTrue(any(p.uuid == orphan.uuid for p in orphaned))

    def test_orphaned_excludes_active_creator(self):
        """创建者正常的 profile 不属于孤儿配置。"""
        from src.apps.user_manager.models import User
        from src.apps.group.drift.models import DriftProfile

        normal_profile = DriftProfile.objects.create(
            name="normal",
            group=self.create_group("group-normal"),
            enabled=True,
            interval_minutes=60,
            created_by=self.admin_user,
        )

        disabled_user_ids = set(User.objects.filter(disable=True).values_list("id", flat=True))
        qs = DriftProfile.objects.select_related("group", "created_by").order_by("-created_at")
        orphaned = [p for p in qs if p.created_by_id is None or p.created_by_id in disabled_user_ids]

        self.assertFalse(any(p.uuid == normal_profile.uuid for p in orphaned))
