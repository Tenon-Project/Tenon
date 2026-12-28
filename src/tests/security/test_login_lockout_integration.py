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
        """重置缓存并创建安全测试用户。"""
        cache.clear()
        self.users, _ = create_security_fixtures()
        self.user = self.users["sec_super_admin"]
        self.username = self.user.userName
        self.wrong_ip = "9.9.9.9"

    def test_account_lockout_prevents_login_regardless_of_ip(self):
        """账户触发锁定后，任意 IP 都无法登录该账户。"""
        for _ in range(5):
            record_failed_attempt(self.wrong_ip, self.username, account_exists=True)

        self.assertTrue(evaluate_lockout("1.1.1.1", self.username).locked)
        self.assertTrue(evaluate_lockout("2.2.2.2", self.username).locked)
        self.assertEqual(evaluate_lockout("1.1.1.1", self.username).reason, LOCK_REASON_ACCOUNT)

    def test_ip_lockout_blocks_all_users_on_that_ip(self):
        """同一 IP 累计失败触发锁定后，该 IP 上所有账户都被拒绝。"""
        for _ in range(20):
            record_failed_attempt(self.wrong_ip, "various_user", account_exists=True)

        self.assertTrue(evaluate_lockout(self.wrong_ip, "anyone").locked)
        self.assertEqual(evaluate_lockout(self.wrong_ip, "anyone").reason, LOCK_REASON_IP)
        self.assertFalse(evaluate_lockout("8.8.8.8", "anyone").locked)

    def test_successful_login_clears_account_lock(self):
        """清除账户失败计数后，锁定与计数缓存均被删除。"""
        for _ in range(5):
            record_failed_attempt(self.wrong_ip, self.username, account_exists=True)
        self.assertTrue(evaluate_lockout(self.wrong_ip, self.username).locked)

        clear_account_failures(self.username)

        self.assertFalse(evaluate_lockout(self.wrong_ip, self.username).locked)
        self.assertIsNone(cache.get(_account_fail_key(self.username)))
        self.assertIsNone(cache.get(_account_lock_key(self.username)))

    def test_nonexistent_user_only_increments_ip(self):
        """账户不存在时只累计 IP 侧计数，不产生账户键。"""
        self.assertFalse(username_exists("ghost_user_xyz"))

        for _ in range(10):
            record_failed_attempt(self.wrong_ip, "ghost_user_xyz", account_exists=False)

        self.assertIsNone(cache.get(_account_fail_key("ghost_user_xyz")))
        self.assertIsNone(cache.get(_account_lock_key("ghost_user_xyz")))
        self.assertIsNotNone(cache.get(_ip_fail_key(self.wrong_ip)))

    def test_lockout_does_not_reveal_account_existence(self):
        """锁定判定不泄露账户存在性（对不存在账户不单独暴露）。"""
        for _ in range(5):
            record_failed_attempt(self.wrong_ip, self.username, account_exists=True)

        decision = evaluate_lockout(self.wrong_ip, self.username)
        self.assertTrue(decision.locked)
        self.assertEqual(decision.reason, LOCK_REASON_ACCOUNT)

        decision_ghost = evaluate_lockout(self.wrong_ip, "ghost_user_xyz")
        self.assertFalse(decision_ghost.locked)

    def test_ip_counter_outlives_account_clear(self):
        """账户锁定解除后，IP 失败计数仍保留。"""
        for _ in range(5):
            record_failed_attempt(self.wrong_ip, self.username, account_exists=True)

        clear_account_failures(self.username)

        self.assertFalse(evaluate_lockout(self.wrong_ip, self.username).locked)
        ip_fail = cache.get(_ip_fail_key(self.wrong_ip))
        self.assertIsNotNone(ip_fail)
        self.assertEqual(ip_fail, 5)
