"""登录失败锁定策略的单元测试。

覆盖账号级与 IP 级失败计数、锁定阈值、锁定原因优先级、
计数器清理以及不存在用户场景下的计数行为。
"""
from django.test import TestCase
from django.core.cache import cache

from src.apps.auth.services.login_lockout import (
    evaluate_lockout,
    record_failed_attempt,
    clear_account_failures,
    LockoutDecision,
    LOCK_REASON_ACCOUNT,
    LOCK_REASON_IP,
    _account_fail_key,
    _account_lock_key,
    _ip_fail_key,
    _ip_lock_key,
)


class AccountLockoutTest(TestCase):
    """账号级锁定策略测试。"""

    def setUp(self):
        """清空缓存，保证计数从零开始。"""
        cache.clear()

    def test_account_unlocked_by_default(self):
        """默认状态下账号不应被锁定。"""
        decision = evaluate_lockout("1.2.3.4", "alice")
        self.assertFalse(decision.locked)

    def test_account_locks_after_threshold_failures(self):
        """达到失败阈值后账号应被锁定并给出账号级原因。"""
        for i in range(4):
            record_failed_attempt("1.2.3.4", "alice", account_exists=True)
            decision = evaluate_lockout("1.2.3.4", "alice")
            self.assertFalse(decision.locked, f"should not be locked after {i+1} failures")

        record_failed_attempt("1.2.3.4", "alice", account_exists=True)
        decision = evaluate_lockout("1.2.3.4", "alice")
        self.assertTrue(decision.locked)
        self.assertEqual(decision.reason, LOCK_REASON_ACCOUNT)

    def test_account_lockout_is_username_specific(self):
        """账号锁定只影响对应用户名，不影响其他用户名。"""
        for _ in range(5):
            record_failed_attempt("1.2.3.4", "alice", account_exists=True)

        decision_alice = evaluate_lockout("1.2.3.4", "alice")
        self.assertTrue(decision_alice.locked)

        decision_bob = evaluate_lockout("1.2.3.4", "bob")
        self.assertFalse(decision_bob.locked)

    def test_account_lock_blocks_all_ips(self):
        """账号级锁定应跨来源 IP 生效。"""
        for _ in range(5):
            record_failed_attempt("1.2.3.4", "alice", account_exists=True)

        decision = evaluate_lockout("9.8.7.6", "alice")
        self.assertTrue(decision.locked)
        self.assertEqual(decision.reason, LOCK_REASON_ACCOUNT)


class IPLockoutTest(TestCase):
    """IP 级锁定策略测试。"""

    def setUp(self):
        """清空缓存，保证计数从零开始。"""
        cache.clear()

    def test_ip_unlocked_by_default(self):
        """默认状态下 IP 不应被锁定。"""
        decision = evaluate_lockout("1.2.3.4", "")
        self.assertFalse(decision.locked)

    def test_ip_locks_after_threshold_failures(self):
        """IP 失败计数达到阈值后应锁定并给出 IP 级原因。"""
        for i in range(19):
            record_failed_attempt("1.2.3.4", f"user_{i}", account_exists=True)
            decision = evaluate_lockout("1.2.3.4", "anyone")
            self.assertFalse(decision.locked, f"should not be locked after {i+1} failures")

        record_failed_attempt("1.2.3.4", "user_19", account_exists=True)
        decision = evaluate_lockout("1.2.3.4", "anyone")
        self.assertTrue(decision.locked)
        self.assertEqual(decision.reason, LOCK_REASON_IP)

    def test_ip_lockout_is_ip_specific(self):
        """IP 锁定只影响对应来源 IP。"""
        for _ in range(20):
            record_failed_attempt("1.2.3.4", "alice", account_exists=True)

        decision_bad_ip = evaluate_lockout("1.2.3.4", "anyone")
        self.assertTrue(decision_bad_ip.locked)

        decision_good_ip = evaluate_lockout("5.6.7.8", "anyone")
        self.assertFalse(decision_good_ip.locked)

    def test_ip_counter_increments_for_nonexistent_user(self):
        """用户不存在时仍应累加 IP 计数并可触发 IP 锁定。"""
        for i in range(19):
            record_failed_attempt("1.2.3.4", f"ghost_{i}", account_exists=False)

        self.assertEqual(cache.get(_ip_fail_key("1.2.3.4")), 19)

        record_failed_attempt("1.2.3.4", "ghost_19", account_exists=False)
        decision = evaluate_lockout("1.2.3.4", "")
        self.assertTrue(decision.locked)


class AccountCounterResetTest(TestCase):
    """登录成功后计数器清理测试。"""

    def setUp(self):
        """清空缓存，保证计数从零开始。"""
        cache.clear()

    def test_successful_login_clears_account_counter(self):
        """登录成功应清空账号失败计数与锁定标记。"""
        for _ in range(4):
            record_failed_attempt("1.2.3.4", "alice", account_exists=True)

        self.assertEqual(cache.get(_account_fail_key("alice")), 4)

        clear_account_failures("alice")

        self.assertIsNone(cache.get(_account_fail_key("alice")))
        self.assertIsNone(cache.get(_account_lock_key("alice")))

    def test_successful_login_clears_account_lock(self):
        """登录成功应解除账号级锁定。"""
        for _ in range(5):
            record_failed_attempt("1.2.3.4", "alice", account_exists=True)

        self.assertTrue(evaluate_lockout("1.2.3.4", "alice").locked)

        clear_account_failures("alice")

        self.assertFalse(evaluate_lockout("1.2.3.4", "alice").locked)

    def test_successful_login_does_not_clear_ip_counter(self):
        """登录成功不应清空 IP 级失败计数。"""
        for _ in range(5):
            record_failed_attempt("1.2.3.4", "alice", account_exists=True)

        clear_account_failures("alice")

        self.assertIsNotNone(cache.get(_ip_fail_key("1.2.3.4")))


class NonExistentUserTest(TestCase):
    """不存在用户的计数行为测试。"""

    def setUp(self):
        """清空缓存，保证计数从零开始。"""
        cache.clear()

    def test_nonexistent_user_does_not_increment_account_counter(self):
        """用户不存在时不应累加账号级失败计数。"""
        record_failed_attempt("1.2.3.4", "ghost", account_exists=False)
        self.assertIsNone(cache.get(_account_fail_key("ghost")))

    def test_nonexistent_user_does_increment_ip_counter(self):
        """用户不存在时仍应累加 IP 级失败计数。"""
        record_failed_attempt("1.2.3.4", "ghost", account_exists=False)
        self.assertEqual(cache.get(_ip_fail_key("1.2.3.4")), 1)

    def test_nonexistent_user_never_account_locked(self):
        """用户不存在时无论失败多少次都不应触发账号锁定。"""
        for _ in range(100):
            record_failed_attempt("1.2.3.4", "ghost", account_exists=False)

        self.assertIsNone(cache.get(_account_lock_key("ghost")))


class AccountLockPriorityTest(TestCase):
    """锁定原因优先级测试。"""

    def setUp(self):
        """清空缓存，保证计数从零开始。"""
        cache.clear()

    def test_account_lock_takes_priority_over_ip_lock(self):
        """账号锁定与 IP 锁定并存时应优先报告账号级原因。"""
        for _ in range(5):
            record_failed_attempt("1.2.3.4", "alice", account_exists=True)

        cache.set(_ip_lock_key("1.2.3.4"), 1, 900)

        decision = evaluate_lockout("1.2.3.4", "alice")
        self.assertTrue(decision.locked)
        self.assertEqual(decision.reason, LOCK_REASON_ACCOUNT)


class LockoutDecisionDataclassTest(TestCase):
    """LockoutDecision 工厂方法测试。"""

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
