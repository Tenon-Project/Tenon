"""集成测试：通过锁定服务与真实用户数据验证账户+IP 双轨锁定。"""
import pytest
from django.test import TestCase
from django.core.cache import cache

from src.apps.auth.services.login_lockout import (
    evaluate_lockout,
    record_failed_attempt,
    clear_account_failures,
    _account_lock_key,
    _ip_lock_key,
    _account_fail_key,
    _ip_fail_key,
    LOCK_REASON_ACCOUNT,
    LOCK_REASON_IP,
)
from src.apps.user_manager.util.userUtils import username_exists
from src.tests.security.fixtures import create_security_fixtures


@pytest.mark.security
class LoginLockoutIntegrationTest(TestCase):
    """验证锁定服务与真实用户数据的集成。"""

    def setUp(self):
        cache.clear()
        self.users, _ = create_security_fixtures()
        self.user = self.users["sec_super_admin"]
        self.username = self.user.userName
        self.wrong_ip = "9.9.9.9"

    def test_account_lockout_prevents_login_regardless_of_ip(self):
        for _ in range(5):
            record_failed_attempt(self.wrong_ip, self.username, account_exists=True)

        self.assertTrue(evaluate_lockout("1.1.1.1", self.username).locked)
        self.assertTrue(evaluate_lockout("2.2.2.2", self.username).locked)
        self.assertEqual(evaluate_lockout("1.1.1.1", self.username).reason, LOCK_REASON_ACCOUNT)

    def test_ip_lockout_blocks_all_users_on_that_ip(self):
        for _ in range(20):
            record_failed_attempt(self.wrong_ip, "various_user", account_exists=True)

        self.assertTrue(evaluate_lockout(self.wrong_ip, "anyone").locked)
        self.assertEqual(evaluate_lockout(self.wrong_ip, "anyone").reason, LOCK_REASON_IP)
        self.assertFalse(evaluate_lockout("8.8.8.8", "anyone").locked)

    def test_successful_login_clears_account_lock(self):
        for _ in range(5):
            record_failed_attempt(self.wrong_ip, self.username, account_exists=True)
        self.assertTrue(evaluate_lockout(self.wrong_ip, self.username).locked)

        clear_account_failures(self.username)

        self.assertFalse(evaluate_lockout(self.wrong_ip, self.username).locked)
        self.assertIsNone(cache.get(_account_fail_key(self.username)))
        self.assertIsNone(cache.get(_account_lock_key(self.username)))

    def test_nonexistent_user_only_increments_ip(self):
        self.assertFalse(username_exists("ghost_user_xyz"))

        for _ in range(10):
            record_failed_attempt(self.wrong_ip, "ghost_user_xyz", account_exists=False)

        self.assertIsNone(cache.get(_account_fail_key("ghost_user_xyz")))
        self.assertIsNone(cache.get(_account_lock_key("ghost_user_xyz")))
        self.assertIsNotNone(cache.get(_ip_fail_key(self.wrong_ip)))

    def test_lockout_does_not_reveal_account_existence(self):
        for _ in range(5):
            record_failed_attempt(self.wrong_ip, self.username, account_exists=True)

        decision = evaluate_lockout(self.wrong_ip, self.username)
        self.assertTrue(decision.locked)
        self.assertEqual(decision.reason, LOCK_REASON_ACCOUNT)

        decision_ghost = evaluate_lockout(self.wrong_ip, "ghost_user_xyz")
        self.assertFalse(decision_ghost.locked)

    def test_ip_counter_outlives_account_clear(self):
        for _ in range(5):
            record_failed_attempt(self.wrong_ip, self.username, account_exists=True)

        clear_account_failures(self.username)

        self.assertFalse(evaluate_lockout(self.wrong_ip, self.username).locked)
        ip_fail = cache.get(_ip_fail_key(self.wrong_ip))
        self.assertIsNotNone(ip_fail)
        self.assertEqual(ip_fail, 5)
