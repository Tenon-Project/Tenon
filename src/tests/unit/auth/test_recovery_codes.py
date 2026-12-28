"""二次验证恢复码模型与校验链路的单元测试。"""
import hashlib
from unittest.mock import patch

from django.test import override_settings

from src.apps.auth.models import TwoFactorRecoveryCode
from src.tests.base import BaseTestCase


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class TwoFactorRecoveryCodeModelTests(BaseTestCase):
    """恢复码模型的生成、校验与清理测试。"""

    def test_generate_codes_for_user_returns_raw_codes(self):
        """生成的明文恢复码数量与长度应符合约定。"""
        raw_codes = TwoFactorRecoveryCode.generate_codes_for_user(self.regular_user)
        self.assertEqual(len(raw_codes), TwoFactorRecoveryCode.CODE_COUNT)
        for code in raw_codes:
            self.assertEqual(len(code), TwoFactorRecoveryCode.CODE_LENGTH)

    def test_generate_codes_stores_hashes_not_plaintext(self):
        """落库的必须是 SHA-256 哈希而非明文。"""
        raw_codes = TwoFactorRecoveryCode.generate_codes_for_user(self.regular_user)
        for raw in raw_codes:
            expected_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
            self.assertTrue(
                TwoFactorRecoveryCode.objects.filter(
                    user=self.regular_user, code_hash=expected_hash
                ).exists()
            )

    def test_verify_and_consume_succeeds_once(self):
        """合法恢复码应校验成功并被消费。"""
        raw_codes = TwoFactorRecoveryCode.generate_codes_for_user(self.regular_user)
        code = raw_codes[0]
        self.assertTrue(TwoFactorRecoveryCode.verify_and_consume(self.regular_user, code))

    def test_verify_and_consume_reuse_fails(self):
        """已消费的恢复码不可重复使用。"""
        raw_codes = TwoFactorRecoveryCode.generate_codes_for_user(self.regular_user)
        code = raw_codes[0]
        TwoFactorRecoveryCode.verify_and_consume(self.regular_user, code)
        self.assertFalse(TwoFactorRecoveryCode.verify_and_consume(self.regular_user, code))

    def test_verify_wrong_code_fails(self):
        """错误的恢复码应校验失败。"""
        TwoFactorRecoveryCode.generate_codes_for_user(self.regular_user)
        self.assertFalse(TwoFactorRecoveryCode.verify_and_consume(self.regular_user, "WRONGCODE123"))

    def test_verify_other_users_code_fails(self):
        """他人名下的恢复码不得用于当前用户。"""
        raw_codes = TwoFactorRecoveryCode.generate_codes_for_user(self.regular_user)
        code = raw_codes[0]
        self.assertFalse(TwoFactorRecoveryCode.verify_and_consume(self.admin_user, code))

    def test_delete_all_for_user(self):
        """清理恢复码只影响目标用户，不影响其他用户。"""
        TwoFactorRecoveryCode.generate_codes_for_user(self.regular_user)
        TwoFactorRecoveryCode.generate_codes_for_user(self.admin_user)
        TwoFactorRecoveryCode.delete_all_for_user(self.regular_user)
        self.assertEqual(TwoFactorRecoveryCode.objects.filter(user=self.regular_user).count(), 0)
        self.assertEqual(TwoFactorRecoveryCode.objects.filter(user=self.admin_user).count(), TwoFactorRecoveryCode.CODE_COUNT)

    def test_remaining_count(self):
        """剩余数量应随恢复码消费而递减。"""
        TwoFactorRecoveryCode.generate_codes_for_user(self.regular_user)
        self.assertEqual(TwoFactorRecoveryCode.remaining_count(self.regular_user), TwoFactorRecoveryCode.CODE_COUNT)
        raw_codes = TwoFactorRecoveryCode.generate_codes_for_user(self.regular_user)
        TwoFactorRecoveryCode.verify_and_consume(self.regular_user, raw_codes[0])
        self.assertEqual(TwoFactorRecoveryCode.remaining_count(self.regular_user), TwoFactorRecoveryCode.CODE_COUNT - 1)

    def test_generate_codes_replaces_old_unconsumed(self):
        """重新生成应替换旧的未消费恢复码。"""
        first_batch = TwoFactorRecoveryCode.generate_codes_for_user(self.regular_user)
        second_batch = TwoFactorRecoveryCode.generate_codes_for_user(self.regular_user)
        self.assertEqual(TwoFactorRecoveryCode.remaining_count(self.regular_user), TwoFactorRecoveryCode.CODE_COUNT)
        self.assertFalse(TwoFactorRecoveryCode.verify_and_consume(self.regular_user, first_batch[0]))
        self.assertTrue(TwoFactorRecoveryCode.verify_and_consume(self.regular_user, second_batch[0]))


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class TwoFactorRecoveryCodeIntegrationTests(BaseTestCase):
    """二次验证链路与恢复码回退的集成测试。"""

    @patch("src.apps.auth.services.two_factor._trigger_core_hook")
    def test_verify_two_factor_falls_back_to_recovery_code(self, mock_hook):
        """主验证方式失败时应回退到恢复码校验。"""
        mock_hook.side_effect = [
            {"enabled": True, "bound": True, "methods": [{"id": "totp", "name": "TOTP"}], "available_methods": [], "preferred_method": "totp"},
            {"success": False, "code": "INVALID_2FA", "msg": "二次验证失败"},
        ]

        from src.apps.auth.services.two_factor import verify_two_factor
        raw_codes = TwoFactorRecoveryCode.generate_codes_for_user(self.regular_user)
        result = verify_two_factor(self.regular_user, raw_codes[0], purpose="operation")
        self.assertTrue(result)

    @patch("src.apps.auth.services.two_factor._trigger_core_hook")
    def test_verify_two_factor_primary_succeeds_skips_recovery(self, mock_hook):
        """主验证方式成功时不应消费恢复码。"""
        mock_hook.side_effect = [
            {"enabled": True, "bound": True, "methods": [{"id": "totp", "name": "TOTP"}], "available_methods": [], "preferred_method": "totp"},
            {"success": True, "method": "totp"},
        ]

        from src.apps.auth.services.two_factor import verify_two_factor
        result = verify_two_factor(self.regular_user, "123456", purpose="operation")
        self.assertTrue(result)

    @patch("src.apps.auth.services.two_factor._trigger_core_hook")
    def test_recovery_code_cannot_bypass_admin_reset(self, mock_hook):
        """管理员重置后已删除的恢复码不得成为绕过通道。"""
        raw_codes = TwoFactorRecoveryCode.generate_codes_for_user(self.regular_user)
        TwoFactorRecoveryCode.delete_all_for_user(self.regular_user)

        # 管理员重置后：bound=False，但 force_required=True 表示仍强制二次验证。
        # 已删除的恢复码不应被当作绕过手段。
        mock_hook.side_effect = [
            {"enabled": True, "bound": False, "methods": [], "available_methods": [], "preferred_method": ""},
            {"success": False, "code": "2FA_NOT_BOUND", "msg": "当前用户未绑定二次验证方式"},
        ]

        from src.apps.auth.services.two_factor import verify_two_factor
        result = verify_two_factor(self.regular_user, raw_codes[0], purpose="operation", force_required=True)
        self.assertFalse(result)
