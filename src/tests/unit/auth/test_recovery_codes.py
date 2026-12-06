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

    def test_generate_codes_for_user_returns_raw_codes(self):
        raw_codes = TwoFactorRecoveryCode.generate_codes_for_user(self.regular_user)
        self.assertEqual(len(raw_codes), TwoFactorRecoveryCode.CODE_COUNT)
        for code in raw_codes:
            self.assertEqual(len(code), TwoFactorRecoveryCode.CODE_LENGTH)

    def test_generate_codes_stores_hashes_not_plaintext(self):
        raw_codes = TwoFactorRecoveryCode.generate_codes_for_user(self.regular_user)
        for raw in raw_codes:
            expected_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
            self.assertTrue(
                TwoFactorRecoveryCode.objects.filter(
                    user=self.regular_user, code_hash=expected_hash
                ).exists()
            )

    def test_verify_and_consume_succeeds_once(self):
        raw_codes = TwoFactorRecoveryCode.generate_codes_for_user(self.regular_user)
        code = raw_codes[0]
        self.assertTrue(TwoFactorRecoveryCode.verify_and_consume(self.regular_user, code))

    def test_verify_and_consume_reuse_fails(self):
        raw_codes = TwoFactorRecoveryCode.generate_codes_for_user(self.regular_user)
        code = raw_codes[0]
        TwoFactorRecoveryCode.verify_and_consume(self.regular_user, code)
        self.assertFalse(TwoFactorRecoveryCode.verify_and_consume(self.regular_user, code))

    def test_verify_wrong_code_fails(self):
        TwoFactorRecoveryCode.generate_codes_for_user(self.regular_user)
        self.assertFalse(TwoFactorRecoveryCode.verify_and_consume(self.regular_user, "WRONGCODE123"))

    def test_verify_other_users_code_fails(self):
        raw_codes = TwoFactorRecoveryCode.generate_codes_for_user(self.regular_user)
        code = raw_codes[0]
        self.assertFalse(TwoFactorRecoveryCode.verify_and_consume(self.admin_user, code))

    def test_delete_all_for_user(self):
        TwoFactorRecoveryCode.generate_codes_for_user(self.regular_user)
        TwoFactorRecoveryCode.generate_codes_for_user(self.admin_user)
        TwoFactorRecoveryCode.delete_all_for_user(self.regular_user)
        self.assertEqual(TwoFactorRecoveryCode.objects.filter(user=self.regular_user).count(), 0)
        self.assertEqual(TwoFactorRecoveryCode.objects.filter(user=self.admin_user).count(), TwoFactorRecoveryCode.CODE_COUNT)

    def test_remaining_count(self):
        TwoFactorRecoveryCode.generate_codes_for_user(self.regular_user)
        self.assertEqual(TwoFactorRecoveryCode.remaining_count(self.regular_user), TwoFactorRecoveryCode.CODE_COUNT)
        raw_codes = TwoFactorRecoveryCode.generate_codes_for_user(self.regular_user)
        TwoFactorRecoveryCode.verify_and_consume(self.regular_user, raw_codes[0])
        self.assertEqual(TwoFactorRecoveryCode.remaining_count(self.regular_user), TwoFactorRecoveryCode.CODE_COUNT - 1)

    def test_generate_codes_replaces_old_unconsumed(self):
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

    @patch("src.apps.auth.services.two_factor._trigger_core_hook")
    def test_verify_two_factor_falls_back_to_recovery_code(self, mock_hook):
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
        mock_hook.side_effect = [
            {"enabled": True, "bound": True, "methods": [{"id": "totp", "name": "TOTP"}], "available_methods": [], "preferred_method": "totp"},
            {"success": True, "method": "totp"},
        ]

        from src.apps.auth.services.two_factor import verify_two_factor
        result = verify_two_factor(self.regular_user, "123456", purpose="operation")
        self.assertTrue(result)

    @patch("src.apps.auth.services.two_factor._trigger_core_hook")
    def test_recovery_code_cannot_bypass_admin_reset(self, mock_hook):
        raw_codes = TwoFactorRecoveryCode.generate_codes_for_user(self.regular_user)
        TwoFactorRecoveryCode.delete_all_for_user(self.regular_user)

        # After admin reset: bound=False, but force_required=True means 2FA is still required.
        # The deleted recovery codes should NOT work as a bypass.
        mock_hook.side_effect = [
            {"enabled": True, "bound": False, "methods": [], "available_methods": [], "preferred_method": ""},
            {"success": False, "code": "2FA_NOT_BOUND", "msg": "当前用户未绑定二次验证方式"},
        ]

        from src.apps.auth.services.two_factor import verify_two_factor
        result = verify_two_factor(self.regular_user, raw_codes[0], purpose="operation", force_required=True)
        self.assertFalse(result)
