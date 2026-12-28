"""核心能力（二次验证、验证码、OAuth2）系统设置的单元测试。"""
from src.tests.base import BaseTestCase


class CoreCapabilitySettingsTests(BaseTestCase):
    """核心能力配置项的默认值、落库与开关联动测试。"""

    def test_config_schema_contains_core_capability_groups(self):
        """配置 schema 应包含核心能力分组及其默认值。"""
        from src.apps.setting.entity.Config import Config

        config = Config()

        self.assertTrue(config.two_factor.enabled.value)
        self.assertEqual(config.two_factor.preferred_provider.value, "totp")
        self.assertTrue(config.captcha.enabled.value)
        self.assertEqual(config.captcha.provider.value, "traditional")
        self.assertEqual(config.captcha.trigger_after_failures.value, 1)
        self.assertTrue(config.oauth2.enabled.value)
        self.assertTrue(config.oauth2.auto_create_user.value)
        self.assertEqual(config.oauth2.default_permission_group.value, "普通用户(user)")
        self.assertEqual(config.oauth2.state_ttl_seconds.value, 600)
        self.assertEqual(config.oauth2.login_ticket_ttl_seconds.value, 300)

    def test_update_schema_creates_core_capability_rows(self):
        """schema 同步应创建核心能力相关的设置行。"""
        from src.apps.setting.models import Settings

        Settings.update_database_schema()

        keys = set(Settings.objects.values_list("key", flat=True))
        self.assertIn("two_factor.enabled", keys)
        self.assertIn("two_factor.preferred_provider", keys)
        self.assertIn("captcha.enabled", keys)
        self.assertIn("captcha.provider", keys)
        self.assertIn("captcha.trigger_after_failures", keys)
        self.assertIn("oauth2.enabled", keys)
        self.assertIn("oauth2.auto_create_user", keys)
        self.assertIn("oauth2.default_permission_group", keys)
        self.assertIn("oauth2.frontend_callback_url", keys)
        self.assertIn("oauth2.state_ttl_seconds", keys)
        self.assertIn("oauth2.login_ticket_ttl_seconds", keys)

    def test_registry_setting_helpers_read_system_rows(self):
        """各注册表的设置读取助手应读到系统设置行的值。"""
        from src.apps.core.captcha.registry import _setting as captcha_setting
        from src.apps.core.oauth2.registry import _setting as oauth2_setting
        from src.apps.core.two_factor.registry import _setting as two_factor_setting

        self.create_setting("captcha.trigger_after_failures", "4")
        self.create_setting("oauth2.default_permission_group", "测试组")
        self.create_setting("two_factor.preferred_provider", "email")

        self.assertEqual(captcha_setting("captcha.trigger_after_failures", 1, int), 4)
        self.assertEqual(oauth2_setting("oauth2.default_permission_group", "", str), "测试组")
        self.assertEqual(two_factor_setting("two_factor.preferred_provider", "totp", str), "email")

    def test_captcha_enabled_switch_blocks_challenge(self):
        """关闭验证码开关后应直接放行，不再要求作答。"""
        from src.apps.core.captcha.registry import captcha_registry

        captcha_registry.clear()
        self.addCleanup(captcha_registry.clear)
        self.create_setting("captcha.enabled", "False")
        self.create_setting("captcha.provider", "traditional")
        captcha_registry.register_provider({
            "id": "traditional",
            "type": "traditional",
            "enabled": True,
            "configured": True,
        })

        result = captcha_registry.before_login_password_verify({
            "failed_count": 99,
            "request_data": {},
        })

        self.assertEqual(result, {"required": False, "verified": True})

    def test_two_factor_enabled_switch_blocks_user_state(self):
        """关闭二次验证开关后用户状态应报告未启用且无可用方式。"""
        from src.apps.core.two_factor.registry import two_factor_registry

        two_factor_registry.clear()
        self.addCleanup(two_factor_registry.clear)
        self.create_setting("two_factor.enabled", "False")
        two_factor_registry.register_provider({
            "id": "totp",
            "type": "totp",
            "enabled": True,
            "configured": True,
        })

        result = two_factor_registry.user_state({"user_id": self.admin_user.id})

        self.assertFalse(result["enabled"])
        self.assertFalse(result["required"])
        self.assertEqual(result["available_methods"], [])

    def test_oauth2_enabled_switch_blocks_login_methods(self):
        """关闭 OAuth2 开关后登录方式列表应为空。"""
        from src.apps.core.oauth2.registry import oauth2_registry

        oauth2_registry.clear()
        self.addCleanup(oauth2_registry.clear)
        self.create_setting("oauth2.enabled", "False")
        oauth2_registry.register_provider({
            "id": "github",
            "name": "GitHub",
            "enabled": True,
            "client_id": "client",
            "client_secret": "secret",
            "authorization_url": "https://github.com/login/oauth/authorize",
            "token_url": "https://github.com/login/oauth/access_token",
            "userinfo_url": "https://api.github.com/user",
            "redirect_uri": "http://localhost/api/oauth2/callback",
        })

        self.assertEqual(oauth2_registry.login_methods({"lang": "zh-CN"}), [])

    def test_oauth2_success_redirect_uses_restored_callback_setting(self):
        """授权成功跳转应使用系统设置中的前端回调地址。"""
        from src.apps.core.oauth2.registry import oauth2_registry

        self.create_setting("oauth2.frontend_callback_url", "/login/oauth2/callback")

        redirect_url = oauth2_registry._build_success_redirect(
            {},
            {"access": "access-token", "refresh": "refresh-token", "provider": "github"},
        )

        self.assertEqual(
            redirect_url,
            "/login/oauth2/callback?access=access-token&refresh=refresh-token&provider=github",
        )
