"""login_lockout 单元测试补充。"""
from unittest.mock import patch, MagicMock

import pytest
from django.test import TestCase, override_settings
from django.core.cache import cache

from src.apps.auth.services.login_lockout import (
    LockoutDecision,
    evaluate_lockout,
    record_failed_attempt,
    clear_account_failures,
    _normalize,
    _normalized_account,
    _normalized_ip,
    _coerce_positive_int,
    _increment_counter,
    _account_fail_key,
    _account_lock_key,
    _ip_fail_key,
    _ip_lock_key,
    LOCK_REASON_ACCOUNT,
    LOCK_REASON_IP,
)


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class LockoutDecisionTest(TestCase):
    """LockoutDecision dataclass 测试"""

    def test_unlocked_factory(self):
        d = LockoutDecision.unlocked()
        self.assertFalse(d.locked)
        self.assertEqual(d.reason, "")

    def test_account_locked_factory(self):
        d = LockoutDecision.account_locked()
        self.assertTrue(d.locked)
        self.assertEqual(d.reason, LOCK_REASON_ACCOUNT)

    def test_ip_locked_factory(self):
        d = LockoutDecision.ip_locked()
        self.assertTrue(d.locked)
        self.assertEqual(d.reason, LOCK_REASON_IP)

    def test_frozen_dataclass(self):
        d = LockoutDecision.unlocked()
        with self.assertRaises(AttributeError):
            d.locked = True


class NormalizeHelpersTest(TestCase):
    """规范化辅助函数测试"""

    def test_normalize_strips_whitespace(self):
        self.assertEqual(_normalize("  hello  "), "hello")

    def test_normalize_none_returns_empty(self):
        self.assertEqual(_normalize(None), "")

    def test_normalized_account_lowercases(self):
        self.assertEqual(_normalized_account("Admin"), "admin")

    def test_normalized_ip_fallback(self):
        self.assertEqual(_normalized_ip(""), "unknown")
        self.assertEqual(_normalized_ip(None), "unknown")

    def test_coerce_positive_int_valid(self):
        self.assertEqual(_coerce_positive_int(5, 10), 5)

    def test_coerce_positive_int_zero_returns_default(self):
        self.assertEqual(_coerce_positive_int(0, 10), 10)

    def test_coerce_positive_int_negative_returns_default(self):
        self.assertEqual(_coerce_positive_int(-1, 10), 10)

    def test_coerce_positive_int_none_returns_default(self):
        self.assertEqual(_coerce_positive_int(None, 10), 10)

    def test_coerce_positive_int_string_returns_default(self):
        self.assertEqual(_coerce_positive_int("abc", 10), 10)


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class EvaluateLockoutTest(TestCase):
    """evaluate_lockout 测试"""

    def setUp(self):
        cache.clear()

    def tearDown(self):
        cache.clear()

    def test_no_lockout_when_cache_empty(self):
        result = evaluate_lockout("1.2.3.4", "admin")
        self.assertFalse(result.locked)

    def test_account_lock_key_triggers_lockout(self):
        cache.set(_account_lock_key("admin"), 1, 300)
        result = evaluate_lockout("1.2.3.4", "admin")
        self.assertTrue(result.locked)
        self.assertEqual(result.reason, LOCK_REASON_ACCOUNT)

    def test_ip_lock_key_triggers_lockout(self):
        cache.set(_ip_lock_key("1.2.3.4"), 1, 300)
        result = evaluate_lockout("1.2.3.4", "admin")
        self.assertTrue(result.locked)
        self.assertEqual(result.reason, LOCK_REASON_IP)

    def test_account_lock_takes_priority_over_ip(self):
        cache.set(_account_lock_key("admin"), 1, 300)
        cache.set(_ip_lock_key("1.2.3.4"), 1, 300)
        result = evaluate_lockout("1.2.3.4", "admin")
        self.assertTrue(result.locked)
        self.assertEqual(result.reason, LOCK_REASON_ACCOUNT)


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class RecordFailedAttemptTest(TestCase):
    """record_failed_attempt 测试"""

    def setUp(self):
        cache.clear()

    def tearDown(self):
        cache.clear()

    def _mock_lockout_settings(self, account_threshold=5, account_minutes=5,
                                ip_threshold=20, ip_minutes=15):
        mock_security = MagicMock()
        mock_security.account_lock_threshold = account_threshold
        mock_security.account_lock_minutes = account_minutes
        mock_security.ip_lock_threshold = ip_threshold
        mock_security.ip_lock_minutes = ip_minutes
        return patch(
            "src.apps.auth.services.login_lockout._get_security_config",
            return_value=mock_security,
        )

    def test_failed_attempt_increments_account_counter(self):
        with self._mock_lockout_settings():
            record_failed_attempt("1.2.3.4", "admin", account_exists=True)
            self.assertEqual(cache.get(_account_fail_key("admin")), 1)

    def test_failed_attempt_increments_ip_counter(self):
        with self._mock_lockout_settings():
            record_failed_attempt("1.2.3.4", "admin", account_exists=True)
            self.assertEqual(cache.get(_ip_fail_key("1.2.3.4")), 1)

    def test_nonexistent_user_only_increments_ip(self):
        with self._mock_lockout_settings():
            record_failed_attempt("1.2.3.4", "ghost", account_exists=False)
            self.assertIsNone(cache.get(_account_fail_key("ghost")))
            self.assertEqual(cache.get(_ip_fail_key("1.2.3.4")), 1)

    def test_threshold_triggers_account_lock(self):
        with self._mock_lockout_settings(account_threshold=3):
            for _ in range(3):
                record_failed_attempt("1.2.3.4", "admin", account_exists=True)
            self.assertIsNotNone(cache.get(_account_lock_key("admin")))
            self.assertIsNone(cache.get(_account_fail_key("admin")))

    def test_threshold_triggers_ip_lock(self):
        with self._mock_lockout_settings(ip_threshold=3):
            for _ in range(3):
                record_failed_attempt("1.2.3.4", "user", account_exists=True)
            self.assertIsNotNone(cache.get(_ip_lock_key("1.2.3.4")))


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class ClearAccountFailuresTest(TestCase):
    """clear_account_failures 测试"""

    def setUp(self):
        cache.clear()

    def tearDown(self):
        cache.clear()

    def test_clears_account_keys(self):
        cache.set(_account_fail_key("admin"), 5, 300)
        cache.set(_account_lock_key("admin"), 1, 300)
        clear_account_failures("admin")
        self.assertIsNone(cache.get(_account_fail_key("admin")))
        self.assertIsNone(cache.get(_account_lock_key("admin")))

    def test_does_not_clear_ip_keys(self):
        cache.set(_ip_fail_key("1.2.3.4"), 5, 300)
        cache.set(_ip_lock_key("1.2.3.4"), 1, 300)
        clear_account_failures("admin")
        self.assertIsNotNone(cache.get(_ip_fail_key("1.2.3.4")))
        self.assertIsNotNone(cache.get(_ip_lock_key("1.2.3.4")))

    def test_empty_username_noop(self):
        cache.set(_ip_fail_key("1.2.3.4"), 5, 300)
        clear_account_failures("")
        clear_account_failures(None)
        self.assertIsNotNone(cache.get(_ip_fail_key("1.2.3.4")))


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class IncrementCounterTest(TestCase):
    """_increment_counter 原子递增测试"""

    def setUp(self):
        cache.clear()

    def tearDown(self):
        cache.clear()

    def test_first_increment_returns_1(self):
        result = _increment_counter("test_counter", 300)
        self.assertEqual(result, 1)

    def test_second_increment_returns_2(self):
        _increment_counter("test_counter", 300)
        result = _increment_counter("test_counter", 300)
        self.assertEqual(result, 2)
