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
        """未锁定工厂应返回未锁定且原因为空。"""
        d = LockoutDecision.unlocked()
        self.assertFalse(d.locked)
        self.assertEqual(d.reason, "")

    def test_account_locked_factory(self):
        """账号锁定工厂应返回账号级原因。"""
        d = LockoutDecision.account_locked()
        self.assertTrue(d.locked)
        self.assertEqual(d.reason, LOCK_REASON_ACCOUNT)

    def test_ip_locked_factory(self):
        """IP 锁定工厂应返回 IP 级原因。"""
        d = LockoutDecision.ip_locked()
        self.assertTrue(d.locked)
        self.assertEqual(d.reason, LOCK_REASON_IP)

    def test_frozen_dataclass(self):
        """冻结的 dataclass 不允许修改字段。"""
        d = LockoutDecision.unlocked()
        with self.assertRaises(AttributeError):
            d.locked = True


class NormalizeHelpersTest(TestCase):
    """规范化辅助函数测试。"""

    def test_normalize_strips_whitespace(self):
        """应去除字符串两侧空白。"""
        self.assertEqual(_normalize("  hello  "), "hello")

    def test_normalize_none_returns_empty(self):
        """None 应规范化为空字符串。"""
        self.assertEqual(_normalize(None), "")

    def test_normalized_account_lowercases(self):
        """账号应统一转为小写。"""
        self.assertEqual(_normalized_account("Admin"), "admin")

    def test_normalized_ip_fallback(self):
        """空 IP 应回退为 unknown。"""
        self.assertEqual(_normalized_ip(""), "unknown")
        self.assertEqual(_normalized_ip(None), "unknown")

    def test_coerce_positive_int_valid(self):
        """合法正整数应原样采用。"""
        self.assertEqual(_coerce_positive_int(5, 10), 5)

    def test_coerce_positive_int_zero_returns_default(self):
        """零值应回退为默认值。"""
        self.assertEqual(_coerce_positive_int(0, 10), 10)

    def test_coerce_positive_int_negative_returns_default(self):
        """负数应回退为默认值。"""
        self.assertEqual(_coerce_positive_int(-1, 10), 10)

    def test_coerce_positive_int_none_returns_default(self):
        """None 应回退为默认值。"""
        self.assertEqual(_coerce_positive_int(None, 10), 10)

    def test_coerce_positive_int_string_returns_default(self):
        """非数字字符串应回退为默认值。"""
        self.assertEqual(_coerce_positive_int("abc", 10), 10)


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class EvaluateLockoutTest(TestCase):
    """evaluate_lockout 测试"""

    def setUp(self):
        """清空缓存，保证用例之间互不影响。"""
        cache.clear()

    def tearDown(self):
        """用例结束后再次清空缓存。"""
        cache.clear()

    def test_no_lockout_when_cache_empty(self):
        """缓存为空时不应触发锁定。"""
        result = evaluate_lockout("1.2.3.4", "admin")
        self.assertFalse(result.locked)

    def test_account_lock_key_triggers_lockout(self):
        """存在账号锁定键时应判定为账号级锁定。"""
        cache.set(_account_lock_key("admin"), 1, 300)
        result = evaluate_lockout("1.2.3.4", "admin")
        self.assertTrue(result.locked)
        self.assertEqual(result.reason, LOCK_REASON_ACCOUNT)

    def test_ip_lock_key_triggers_lockout(self):
        """存在 IP 锁定键时应判定为 IP 级锁定。"""
        cache.set(_ip_lock_key("1.2.3.4"), 1, 300)
        result = evaluate_lockout("1.2.3.4", "admin")
        self.assertTrue(result.locked)
        self.assertEqual(result.reason, LOCK_REASON_IP)

    def test_account_lock_takes_priority_over_ip(self):
        """账号锁定与 IP 锁定并存时应优先返回账号级原因。"""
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
        """清空缓存，保证用例之间互不影响。"""
        cache.clear()

    def tearDown(self):
        """用例结束后再次清空缓存。"""
        cache.clear()

    def _mock_lockout_settings(self, account_threshold=5, account_minutes=5,
                                ip_threshold=20, ip_minutes=15):
        """构造锁定阈值配置的 patch 上下文。

        Args:
            account_threshold: 账号级锁定阈值。
            account_minutes: 账号级锁定时长（分钟）。
            ip_threshold: IP 级锁定阈值。
            ip_minutes: IP 级锁定时长（分钟）。

        Returns:
            替换安全配置的 patch 上下文管理器。
        """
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
        """失败尝试应累加账号级计数。"""
        with self._mock_lockout_settings():
            record_failed_attempt("1.2.3.4", "admin", account_exists=True)
            self.assertEqual(cache.get(_account_fail_key("admin")), 1)

    def test_failed_attempt_increments_ip_counter(self):
        """失败尝试应累加 IP 级计数。"""
        with self._mock_lockout_settings():
            record_failed_attempt("1.2.3.4", "admin", account_exists=True)
            self.assertEqual(cache.get(_ip_fail_key("1.2.3.4")), 1)

    def test_nonexistent_user_only_increments_ip(self):
        """用户不存在时只累加 IP 计数，不累加账号计数。"""
        with self._mock_lockout_settings():
            record_failed_attempt("1.2.3.4", "ghost", account_exists=False)
            self.assertIsNone(cache.get(_account_fail_key("ghost")))
            self.assertEqual(cache.get(_ip_fail_key("1.2.3.4")), 1)

    def test_threshold_triggers_account_lock(self):
        """达到账号阈值应写入锁定键并清空失败计数。"""
        with self._mock_lockout_settings(account_threshold=3):
            for _ in range(3):
                record_failed_attempt("1.2.3.4", "admin", account_exists=True)
            self.assertIsNotNone(cache.get(_account_lock_key("admin")))
            self.assertIsNone(cache.get(_account_fail_key("admin")))

    def test_threshold_triggers_ip_lock(self):
        """达到 IP 阈值应写入 IP 锁定键。"""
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
        """清空缓存，保证用例之间互不影响。"""
        cache.clear()

    def tearDown(self):
        """用例结束后再次清空缓存。"""
        cache.clear()

    def test_clears_account_keys(self):
        """应同时清除账号失败计数与账号锁定键。"""
        cache.set(_account_fail_key("admin"), 5, 300)
        cache.set(_account_lock_key("admin"), 1, 300)
        clear_account_failures("admin")
        self.assertIsNone(cache.get(_account_fail_key("admin")))
        self.assertIsNone(cache.get(_account_lock_key("admin")))

    def test_does_not_clear_ip_keys(self):
        """不应波及 IP 级计数与锁定键。"""
        cache.set(_ip_fail_key("1.2.3.4"), 5, 300)
        cache.set(_ip_lock_key("1.2.3.4"), 1, 300)
        clear_account_failures("admin")
        self.assertIsNotNone(cache.get(_ip_fail_key("1.2.3.4")))
        self.assertIsNotNone(cache.get(_ip_lock_key("1.2.3.4")))

    def test_empty_username_noop(self):
        """用户名为空或 None 时不应产生任何副作用。"""
        cache.set(_ip_fail_key("1.2.3.4"), 5, 300)
        clear_account_failures("")
        clear_account_failures(None)
        self.assertIsNotNone(cache.get(_ip_fail_key("1.2.3.4")))


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class IncrementCounterTest(TestCase):
    """_increment_counter 原子递增测试。"""

    def setUp(self):
        """清空缓存，保证用例之间互不影响。"""
        cache.clear()

    def tearDown(self):
        """用例结束后再次清空缓存。"""
        cache.clear()

    def test_first_increment_returns_1(self):
        """首次递增应返回 1。"""
        result = _increment_counter("test_counter", 300)
        self.assertEqual(result, 1)

    def test_second_increment_returns_2(self):
        """第二次递增应返回 2。"""
        _increment_counter("test_counter", 300)
        result = _increment_counter("test_counter", 300)
        self.assertEqual(result, 2)
