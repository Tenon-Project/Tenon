"""command_tool 错误处理路径测试。"""
from io import StringIO
from unittest.mock import patch

from django.test import TestCase, override_settings
from django.core.management import call_command


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class SystemSyncStateErrorHandlingTest(TestCase):
    """系统启动同步服务（替代已废除的 initial_data 命令）错误处理测试"""

    def _sync(self):
        """执行一次系统启动同步（打桩插件清单同步）。"""
        from src.apps.install.services.system_sync import sync_system_state
        with patch(
            "src.apps.plugin.core.manager.plugin_manager.sync_plugin_manifests",
            return_value=["2fa-totp"],
        ):
            return sync_system_state()

    def test_sync_runs_without_error(self):
        """启动同步正常执行不报错，且产出各步骤统计"""
        result = self._sync()
        self.assertEqual(result.plugin_manifests_synced, 1)
        self.assertTrue(result.docker_hub_account_ensured)

    def test_sync_is_idempotent(self):
        """重复执行启动同步不会创建重复数据"""
        from src.apps.user_manager.models import User
        from src.apps.group.playbook.models import CommandTemplate
        from src.apps.container_image.models import DockerRegistryAccount

        self._sync()
        templates_after_first = CommandTemplate.objects.count()
        accounts_after_first = DockerRegistryAccount.objects.count()
        self._sync()
        self.assertEqual(
            CommandTemplate.objects.count(), templates_after_first
        )
        self.assertEqual(
            DockerRegistryAccount.objects.count(), accounts_after_first
        )
        self.assertEqual(User.objects.filter(userName="admin").count(), 0)

    def test_sync_does_not_mark_system_installed(self):
        """启动同步不写 system.installed 标记、不建管理员（首装语义归安装管线）"""
        from src.apps.setting.models import Settings
        from src.apps.user_manager.models import User

        self._sync()
        self.assertFalse(Settings.objects.filter(key='system.installed').exists())
        self.assertFalse(User.objects.filter(userName='admin').exists())

    def test_sync_rejects_spoofed_bootstrap_adapters(self):
        """伪造 bootstrap_auth_adapter 的第三方插件不会被自动启用"""
        from src.apps.plugin.models import Plugin

        Plugin.objects.create(
            name='third-party-auth',
            version='1.0.0',
            directory_name='third-party-auth',
            status='disabled',
            permissions=['command.execute'],
            approved_permissions=[],
            manifest={
                'id': 'third-party-auth',
                'bootstrap_auth_adapter': True,
            },
        )
        self._sync()
        spoofed = Plugin.objects.get(name='third-party-auth')
        self.assertEqual(spoofed.status, 'disabled')
        self.assertEqual(spoofed.approved_permissions, [])


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class SystemSyncSingleInstanceTest(TestCase):
    """启动同步单实例锁与并发保护测试。

    多进程同时启动（ASGI 模块级引导覆盖 daphne 主进程 + reload worker +
    独立 worker/scheduler 容器）时同一时刻只允许一个进程执行同步。
    """

    def _sync_with_outcome(self):
        """执行带跳过原因的启动同步并返回结果对象。"""
        from src.apps.install.services.system_sync import sync_system_state_with_outcome
        with patch(
            "src.apps.plugin.core.manager.plugin_manager.sync_plugin_manifests",
            return_value=["2fa-totp"],
        ):
            return sync_system_state_with_outcome()

    def test_second_concurrent_call_skips_instead_of_running(self):
        """锁已被持有时第二次调用跳过执行，而非重复同步或抛错"""
        from django.core.cache import cache
        from src.util.cache_keys import CACHE_KEY_SYSTEM_SYNC_LOCK

        cache.add(CACHE_KEY_SYSTEM_SYNC_LOCK, "held-by-other-process", timeout=300)
        outcome = self._sync_with_outcome()
        self.assertIsNone(outcome.result)
        self.assertEqual(outcome.skipped_reason, "locked")

    def test_lock_is_released_after_successful_sync(self):
        """同步结束后锁被释放，后续启动进程可再次同步"""
        from django.core.cache import cache
        from src.util.cache_keys import CACHE_KEY_SYSTEM_SYNC_LOCK

        outcome = self._sync_with_outcome()
        self.assertIsNotNone(outcome.result)
        self.assertIsNone(cache.get(CACHE_KEY_SYSTEM_SYNC_LOCK))

    def test_lock_is_released_even_when_sync_fails(self):
        """同步步骤抛错时锁仍被释放，避免 TTL 内其他启动进程全部跳过"""
        from django.core.cache import cache
        from src.util.cache_keys import CACHE_KEY_SYSTEM_SYNC_LOCK

        with patch(
            "src.apps.install.services.system_sync._run_sync_steps",
            side_effect=RuntimeError("boom"),
        ):
            with self.assertRaises(RuntimeError):
                self._sync_with_outcome()
        self.assertIsNone(cache.get(CACHE_KEY_SYSTEM_SYNC_LOCK))

    def test_cache_unavailable_degrades_to_lock_free_execution(self):
        """Redis/缓存不可用时退化为无锁执行，不因锁失败阻断启动"""
        from unittest.mock import patch as _patch

        from django.core.cache import cache
        from src.util.cache_keys import CACHE_KEY_SYSTEM_SYNC_LOCK

        real_add = cache.add

        def _failing_add(*args, **kwargs):
            """模拟缓存 add 操作连接失败。"""
            raise ConnectionError("redis down")

        with _patch.object(cache, "add", side_effect=_failing_add):
            with patch(
                "src.apps.plugin.core.manager.plugin_manager.sync_plugin_manifests",
                return_value=["2fa-totp"],
            ):
                from src.apps.install.services.system_sync import sync_system_state_with_outcome
                outcome = sync_system_state_with_outcome()
        self.assertIsNotNone(outcome.result)
        self.assertIsNone(cache.get(CACHE_KEY_SYSTEM_SYNC_LOCK))

    def test_database_lock_conflict_is_retried_before_failing(self):
        """SQLite 写锁冲突时有界重试，重试成功即正常完成"""
        from django.db import OperationalError

        from src.apps.install.services.system_sync import _sync_with_db_retry

        calls = {"n": 0}

        def _flaky():
            """前两次抛数据库锁冲突、第三次成功的模拟步骤。"""
            calls["n"] += 1
            if calls["n"] < 3:
                raise OperationalError("database is locked")
            from src.apps.install.services.system_sync import SystemSyncResult
            return SystemSyncResult(
                plugin_manifests_synced=1,
                builtin_adapters_enabled=0,
                playbook_templates_created=0,
                docker_hub_account_ensured=True,
            )

        with patch("src.apps.install.services.system_sync._run_sync_steps", side_effect=_flaky):
            result = _sync_with_db_retry()
        self.assertEqual(result.plugin_manifests_synced, 1)
        self.assertEqual(calls["n"], 3)

    def test_database_lock_conflict_raises_after_bounded_retries(self):
        """持续锁冲突在重试上限后向上抛出，由调用方决定 fail-fast 或告警"""
        from django.db import OperationalError

        from src.apps.install.services.system_sync import _sync_with_db_retry

        with patch(
            "src.apps.install.services.system_sync._run_sync_steps",
            side_effect=OperationalError("database is locked"),
        ):
            with self.assertRaises(OperationalError):
                _sync_with_db_retry()


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class ResetAdminErrorHandlingTest(TestCase):
    """resetAdmin 命令错误处理测试"""

    def test_reset_admin_creates_admin_if_missing(self):
        """admin 用户不存在时创建"""
        from src.apps.user_manager.models import User
        User.objects.filter(userName="admin").delete()
        out = StringIO()
        call_command("resetAdmin", stdout=out)
        self.assertTrue(User.objects.filter(userName="admin").exists())

    def test_reset_admin_resets_password(self):
        """admin 用户存在时重置密码"""
        from src.apps.user_manager.models import User
        from src.apps.permission_manager.services import PermissionSeedService
        PermissionSeedService().sync_tables(apply_default_groups=True)
        User.objects.get_or_create(
            userName="admin",
            defaults={
                "realName": "admin",
                "email": "admin@localhost.com",
                "password": "old_hash",
                "passwordSalt": "old_salt",
            },
        )
        out = StringIO()
        call_command("resetAdmin", stdout=out)
        admin = User.objects.get(userName="admin")
        self.assertNotEqual(admin.password, "old_hash")


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class PermissionSeedServiceErrorTest(TestCase):
    """PermissionSeedService 错误处理测试"""

    def test_sync_tables_idempotent(self):
        """重复执行 sync_tables 不报错"""
        from src.apps.permission_manager.services import PermissionSeedService
        svc = PermissionSeedService()
        svc.sync_tables(apply_default_groups=True)
        svc.sync_tables(apply_default_groups=True)  # 第二次不应报错

    def test_invalidate_cache_does_not_fail(self):
        """invalidate_all_permission_cache 不报错"""
        from src.apps.permission_manager.services import PermissionSeedService
        svc = PermissionSeedService()
        svc.invalidate_all_permission_cache()
