"""密码重置全流程安全测试：提交、审批、验证码重置与会话吊销。"""

import uuid
from datetime import timedelta
from unittest.mock import patch

import pytest
from django.test import TestCase, TransactionTestCase
from django.core.cache import cache
from rest_framework.test import APIClient
from django.utils import timezone

from src.apps.auth.models import PasswordResetRequest, UserLoginDevice
from src.apps.auth.services.password_reset import (
    submit_password_reset_request,
    list_pending_reset_requests,
    approve_password_reset_request,
    reject_password_reset_request,
    reset_password_with_code,
    _send_password_reset_email,
    _verify_password_reset_email_code,
    _delete_password_reset_email_code,
    PASSWORD_RESET_RATE_LIMIT,
)
from src.apps.auth.services.login_devices import revoke_all_user_sessions
from src.apps.user_manager.models import User
from src.apps.user_manager.util.userUtils import verify_username_and_password
from src.util.passwordUtils import encrypt_password
from src.util.cache_keys import (
    CACHE_KEY_PASSWORD_RESET_EMAIL,
    CACHE_KEY_PASSWORD_RESET_RATE,
    CACHE_KEY_PASSWORD_RESET_IP_RATE,
)


def _create_user(username: str, *, email: str = None, disable: bool = False) -> User:
    """创建（或复用）一个带固定口令的测试用户。"""
    hashed, salt = encrypt_password("TestPass123!")
    user_email = email or f"{username}@reset-test.local"
    user, _ = User.objects.get_or_create(
        userName=username,
        defaults={
            "realName": username,
            "email": user_email,
            "password": hashed,
            "passwordSalt": salt,
            "isNewUser": False,
            "disable": disable,
        },
    )
    if not _:
        user.email = user_email
        user.disable = disable
        user.save(update_fields=["email", "disable"])
    return user


def _create_login_device(user: User) -> UserLoginDevice:
    """为指定用户创建一条活跃的登录设备记录。"""
    return UserLoginDevice.objects.create(
        user=user,
        session_id=uuid.uuid4(),
        device_name="测试设备",
        access_jti=f"access-jti-{uuid.uuid4()}",
        refresh_jti=f"refresh-jti-{uuid.uuid4()}",
    )


@pytest.mark.security
class PasswordResetSubmitTest(TransactionTestCase):
    """重置申请提交的服务层行为与限流约束。"""

    def setUp(self):
        """清空缓存并准备一个可提交申请的用户。"""
        cache.clear()
        self.user = _create_user("reset_user")
        self.user.realName = "重置用户"
        self.user.save(update_fields=["realName"])

    def tearDown(self):
        """清理缓存，避免影响其他用例。"""
        cache.clear()

    def test_submit_creates_pending_request(self):
        """提交申请后落一条待审批记录。"""
        submit_password_reset_request(self.user.realName, self.user.email)
        req = PasswordResetRequest.objects.filter(user=self.user).first()
        self.assertIsNotNone(req)
        self.assertEqual(req.status, PasswordResetRequest.STATUS_PENDING)

    def test_submit_sets_expiry_to_24_hours(self):
        """申请有效期为 24 小时。"""
        submit_password_reset_request(self.user.realName, self.user.email)
        req = PasswordResetRequest.objects.filter(user=self.user).first()
        delta = req.expires_at - req.created_at
        self.assertAlmostEqual(delta.total_seconds(), 86400, delta=5)

    def test_submit_nonexistent_user_does_not_create_request(self):
        """用户不存在时不创建申请记录。"""
        submit_password_reset_request("不存在用户", "no@such.user")
        self.assertEqual(PasswordResetRequest.objects.count(), 0)

    def test_submit_wrong_email_does_not_create_request(self):
        """邮箱与用户不匹配时不创建申请记录。"""
        submit_password_reset_request(self.user.realName, "wrong@email.com")
        self.assertEqual(PasswordResetRequest.objects.count(), 0)

    def test_submit_disabled_user_does_not_create_request(self):
        """已禁用用户不创建申请记录。"""
        disabled = _create_user("disabled_reset", disable=True)
        submit_password_reset_request(disabled.realName, disabled.email)
        self.assertEqual(PasswordResetRequest.objects.filter(user=disabled).count(), 0)

    def test_submit_duplicate_pending_does_not_create_second(self):
        """重复提交待审批申请只保留一条记录。"""
        submit_password_reset_request(self.user.realName, self.user.email)
        submit_password_reset_request(self.user.realName, self.user.email)
        self.assertEqual(PasswordResetRequest.objects.filter(user=self.user).count(), 1)

    def test_submit_rate_limit_enforced(self):
        """达到限流阈值后不再创建新申请。"""
        for i in range(PASSWORD_RESET_RATE_LIMIT):
            other = _create_user(f"rate_user_{i}")
            submit_password_reset_request(other.realName, other.email)
        rate_key = f"{CACHE_KEY_PASSWORD_RESET_RATE}:{self.user.id}"
        cache.set(rate_key, PASSWORD_RESET_RATE_LIMIT, 3600)
        submit_password_reset_request(self.user.realName, self.user.email)
        self.assertEqual(PasswordResetRequest.objects.filter(user=self.user).count(), 0)

    def test_submit_records_request_ip(self):
        """申请记录保存提交来源 IP。"""
        submit_password_reset_request(self.user.realName, self.user.email, request_ip="203.0.113.9")
        req = PasswordResetRequest.objects.filter(user=self.user).first()
        self.assertEqual(req.request_ip, "203.0.113.9")


@pytest.mark.security
class PasswordResetSubmitApiSecurityTest(TransactionTestCase):
    """重置申请接口的验证码前置、IP 熔断与缓存键登记。"""

    def setUp(self):
        """清空缓存并准备独立客户端与测试用户。"""
        cache.clear()
        self.client = APIClient()
        self.user = _create_user("reset_api_user", email="reset-api@example.com")
        self.user.realName = "接口重置用户"
        self.user.save(update_fields=["realName"])

    def tearDown(self):
        """清理缓存，避免影响其他用例。"""
        cache.clear()

    @patch("src.apps.auth.api.password_reset.enforce_password_reset_captcha", return_value=None)
    def test_password_reset_request_endpoint_accepts_real_name_email_and_records_ip(self, _captcha):
        """接口接受真实姓名加邮箱组合，并记录请求 IP。"""
        response = self.client.post(
            "/api/auth/password-reset/request",
            {
                "realName": self.user.realName,
                "email": self.user.email,
                "captcha": {"provider": "traditional", "challenge_id": "c1", "answer": "abcd"},
            },
            format="json",
            REMOTE_ADDR="198.51.100.23",
        )

        self.assertEqual(response.status_code, 200)
        req = PasswordResetRequest.objects.get(user=self.user)
        self.assertEqual(req.status, PasswordResetRequest.STATUS_PENDING)
        self.assertEqual(req.request_ip, "198.51.100.23")

    @patch("src.apps.auth.api.password_reset.enforce_password_reset_captcha")
    def test_password_reset_request_requires_captcha_before_creating_request(self, captcha_mock):
        """验证码校验未通过时返回 400 且不创建申请。"""
        from src.util.response_serializers import api_fail

        captcha_mock.return_value = api_fail(
            message="请先完成验证码验证",
            code="CAPTCHA_REQUIRED",
            http_status=400,
            requireCaptcha=True,
            captcha={"id": "traditional", "required": True},
        )

        response = self.client.post(
            "/api/auth/password-reset/request",
            {"realName": self.user.realName, "email": self.user.email},
            format="json",
            REMOTE_ADDR="198.51.100.23",
        )

        self.assertEqual(response.status_code, 400)
        self.assertEqual(PasswordResetRequest.objects.count(), 0)

    @patch("src.apps.auth.api.password_reset.enforce_password_reset_captcha", return_value=None)
    def test_password_reset_request_ip_circuit_breaker_returns_429(self, _captcha):
        """同一 IP 连续申请触发熔断后返回 429。"""
        ip = "198.51.100.24"
        for index in range(5):
            user = _create_user(f"reset_burst_{index}", email=f"burst-{index}@example.com")
            user.realName = f"熔断用户{index}"
            user.save(update_fields=["realName"])
            self.client.post(
                "/api/auth/password-reset/request",
                {"realName": user.realName, "email": user.email, "captcha": {"token": "ok"}},
                format="json",
                REMOTE_ADDR=ip,
            )

        blocked = _create_user("reset_burst_blocked", email="burst-blocked@example.com")
        blocked.realName = "熔断用户blocked"
        blocked.save(update_fields=["realName"])
        response = self.client.post(
            "/api/auth/password-reset/request",
            {"realName": blocked.realName, "email": blocked.email, "captcha": {"token": "ok"}},
            format="json",
            REMOTE_ADDR=ip,
        )

        self.assertEqual(response.status_code, 429)
        self.assertFalse(PasswordResetRequest.objects.filter(user=blocked).exists())

    def test_password_reset_ip_rate_cache_key_is_registered(self):
        """密码重置 IP 熔断缓存键必须登记 owner、TTL 与恢复策略。"""
        from src.apps.core.config.cache_key_registry import CACHE_KEY_SPECS

        registered_prefixes = {spec[0] for spec in CACHE_KEY_SPECS}
        self.assertIn(CACHE_KEY_PASSWORD_RESET_IP_RATE, registered_prefixes)


@pytest.mark.security
class PasswordResetAdminApiSecurityTest(TransactionTestCase):
    """管理端待审批列表的信息完整性。"""

    def setUp(self):
        """清空缓存并准备申请用户与管理员账号。"""
        cache.clear()
        self.user = _create_user("reset_admin_api_user", email="reset-admin-api@example.com")
        self.admin = _create_user("reset_admin_api_admin", email="reset-admin@example.com")

    def tearDown(self):
        """清理缓存，避免影响其他用例。"""
        cache.clear()

    def test_pending_request_list_includes_request_ip(self):
        """待审批列表包含申请来源 IP，便于管理员判断风险。"""
        submit_password_reset_request(self.user.realName, self.user.email, request_ip="203.0.113.45")
        result = list_pending_reset_requests()
        self.assertEqual(result["list"][0]["requestIp"], "203.0.113.45")


@pytest.mark.security
class PasswordResetApproveTest(TransactionTestCase):
    """审批通过分支的状态机与邮件失败回滚。"""

    def setUp(self):
        """清空缓存并准备申请用户与审批管理员。"""
        cache.clear()
        self.user = _create_user("approve_user")
        self.admin = _create_user("approve_admin", email="admin@reset-test.local")

    def tearDown(self):
        """清理缓存，避免影响其他用例。"""
        cache.clear()

    @patch("src.apps.auth.services.password_reset._send_password_reset_email", return_value=True)
    def test_approve_sends_email_and_updates_status(self, mock_send):
        """审批通过时发送验证码邮件并把状态置为已批准。"""
        submit_password_reset_request(self.user.realName, self.user.email)
        req = PasswordResetRequest.objects.filter(user=self.user).first()
        result = approve_password_reset_request(str(req.id), self.admin.id)
        self.assertTrue(result["success"])
        req.refresh_from_db()
        self.assertEqual(req.status, PasswordResetRequest.STATUS_APPROVED)
        self.assertEqual(req.approved_by_id, self.admin.id)
        self.assertIsNotNone(req.email_code_sent_at)
        mock_send.assert_called_once_with(self.user)

    def test_approve_nonexistent_request_fails(self):
        """审批不存在的申请返回 NOT_FOUND。"""
        result = approve_password_reset_request(str(uuid.uuid4()), self.admin.id)
        self.assertFalse(result["success"])
        self.assertEqual(result["code"], "NOT_FOUND")

    def test_approve_already_approved_fails(self):
        """重复审批已批准的申请返回 INVALID_STATUS。"""
        req = PasswordResetRequest.objects.create(
            user=self.user,
            status=PasswordResetRequest.STATUS_APPROVED,
            expires_at=timezone.now() + timedelta(hours=24),
        )
        result = approve_password_reset_request(str(req.id), self.admin.id)
        self.assertFalse(result["success"])
        self.assertEqual(result["code"], "INVALID_STATUS")

    def test_approve_expired_request_fails(self):
        """审批已过期的申请返回 EXPIRED 并把状态改为已过期。"""
        req = PasswordResetRequest.objects.create(
            user=self.user,
            status=PasswordResetRequest.STATUS_PENDING,
            expires_at=timezone.now() - timedelta(hours=1),
        )
        result = approve_password_reset_request(str(req.id), self.admin.id)
        self.assertFalse(result["success"])
        self.assertEqual(result["code"], "EXPIRED")
        req.refresh_from_db()
        self.assertEqual(req.status, PasswordResetRequest.STATUS_EXPIRED)

    @patch("src.apps.auth.services.password_reset._send_password_reset_email", return_value=False)
    def test_approve_email_send_failure(self, mock_send):
        """邮件发送失败时申请回退到待审批状态。"""
        submit_password_reset_request(self.user.realName, self.user.email)
        req = PasswordResetRequest.objects.filter(user=self.user).first()
        result = approve_password_reset_request(str(req.id), self.admin.id)
        self.assertFalse(result["success"])
        self.assertEqual(result["code"], "EMAIL_FAILED")
        req.refresh_from_db()
        self.assertEqual(req.status, PasswordResetRequest.STATUS_PENDING)


@pytest.mark.security
class PasswordResetRejectTest(TransactionTestCase):
    """审批拒绝分支的状态约束。"""

    def setUp(self):
        """准备申请用户与拒绝操作的管理员。"""
        self.user = _create_user("reject_user")
        self.admin = _create_user("reject_admin", email="admin2@reset-test.local")

    def test_reject_pending_request(self):
        """拒绝待审批申请后状态变为已拒绝并记录操作人。"""
        req = PasswordResetRequest.objects.create(
            user=self.user,
            status=PasswordResetRequest.STATUS_PENDING,
            expires_at=timezone.now() + timedelta(hours=24),
        )
        result = reject_password_reset_request(str(req.id), self.admin.id)
        self.assertTrue(result["success"])
        req.refresh_from_db()
        self.assertEqual(req.status, PasswordResetRequest.STATUS_REJECTED)
        self.assertEqual(req.approved_by_id, self.admin.id)

    def test_reject_non_pending_fails(self):
        """非待审批状态的申请不能被拒绝。"""
        req = PasswordResetRequest.objects.create(
            user=self.user,
            status=PasswordResetRequest.STATUS_APPROVED,
            expires_at=timezone.now() + timedelta(hours=24),
        )
        result = reject_password_reset_request(str(req.id), self.admin.id)
        self.assertFalse(result["success"])


@pytest.mark.security
class PasswordResetWithCodeTest(TransactionTestCase):
    """凭邮箱验证码重置密码的成功路径与各类失败分支。"""

    def setUp(self):
        """清空缓存并准备申请用户与审批管理员。"""
        cache.clear()
        self.user = _create_user("reset_code_user")
        self.admin = _create_user("reset_code_admin", email="admin3@reset-test.local")

    def tearDown(self):
        """清理缓存，避免影响其他用例。"""
        cache.clear()

    def _setup_approved_request_with_code(self, code="123456"):
        """构造一条已批准申请并把验证码写入缓存。"""
        req = PasswordResetRequest.objects.create(
            user=self.user,
            status=PasswordResetRequest.STATUS_APPROVED,
            expires_at=timezone.now() + timedelta(hours=24),
            email_code_sent_at=timezone.now(),
            approved_by=self.admin,
        )
        cache.set(
            f"{CACHE_KEY_PASSWORD_RESET_EMAIL}:{self.user.id}",
            {"code": code, "created_at": 0},
            600,
        )
        return req

    def test_reset_with_valid_code_succeeds(self):
        """验证码正确时密码被更新且可用新密码登录。"""
        self._setup_approved_request_with_code("654321")
        old_hash = self.user.password
        result = reset_password_with_code(self.user.userName, "654321", "NewPass123!")
        self.assertTrue(result["success"])
        self.user.refresh_from_db()
        self.assertNotEqual(self.user.password, old_hash)
        self.assertTrue(verify_username_and_password(self.user, "NewPass123!"))

    def test_reset_marks_request_as_used(self):
        """重置成功后申请标记为已使用并记录使用时间。"""
        req = self._setup_approved_request_with_code("111111")
        reset_password_with_code(self.user.userName, "111111", "NewPass123!")
        req.refresh_from_db()
        self.assertEqual(req.status, PasswordResetRequest.STATUS_USED)
        self.assertIsNotNone(req.used_at)

    def test_reset_deletes_email_code(self):
        """重置成功后缓存中的验证码被删除，防止二次使用。"""
        self._setup_approved_request_with_code("222222")
        reset_password_with_code(self.user.userName, "222222", "NewPass123!")
        cached = cache.get(f"{CACHE_KEY_PASSWORD_RESET_EMAIL}:{self.user.id}")
        self.assertIsNone(cached)

    def test_reset_with_wrong_code_fails(self):
        """验证码错误时返回 INVALID_CODE。"""
        self._setup_approved_request_with_code("333333")
        result = reset_password_with_code(self.user.userName, "000000", "NewPass123!")
        self.assertFalse(result["success"])
        self.assertEqual(result["code"], "INVALID_CODE")

    def test_reset_no_approved_request_fails(self):
        """没有已批准申请时即便验证码正确也不能重置。"""
        cache.set(
            f"{CACHE_KEY_PASSWORD_RESET_EMAIL}:{self.user.id}",
            {"code": "444444", "created_at": 0},
            600,
        )
        result = reset_password_with_code(self.user.userName, "444444", "NewPass123!")
        self.assertFalse(result["success"])

    def test_reset_expired_request_fails(self):
        """申请已过期时返回 EXPIRED 并把状态改为已过期。"""
        req = PasswordResetRequest.objects.create(
            user=self.user,
            status=PasswordResetRequest.STATUS_APPROVED,
            expires_at=timezone.now() - timedelta(hours=1),
            email_code_sent_at=timezone.now(),
            approved_by=self.admin,
        )
        cache.set(
            f"{CACHE_KEY_PASSWORD_RESET_EMAIL}:{self.user.id}",
            {"code": "555555", "created_at": 0},
            600,
        )
        result = reset_password_with_code(self.user.userName, "555555", "NewPass123!")
        self.assertFalse(result["success"])
        self.assertEqual(result["code"], "EXPIRED")
        req.refresh_from_db()
        self.assertEqual(req.status, PasswordResetRequest.STATUS_EXPIRED)

    def test_reset_already_used_request_fails(self):
        """已使用过的申请不能再次重置密码。"""
        req = PasswordResetRequest.objects.create(
            user=self.user,
            status=PasswordResetRequest.STATUS_USED,
            expires_at=timezone.now() + timedelta(hours=24),
            used_at=timezone.now(),
            approved_by=self.admin,
        )
        cache.set(
            f"{CACHE_KEY_PASSWORD_RESET_EMAIL}:{self.user.id}",
            {"code": "666666", "created_at": 0},
            600,
        )
        result = reset_password_with_code(self.user.userName, "666666", "NewPass123!")
        self.assertFalse(result["success"])
        self.assertEqual(result["code"], "ALREADY_USED")

    def test_reset_nonexistent_user_fails(self):
        """用户不存在时与验证码错误返回同一错误码，避免枚举。"""
        result = reset_password_with_code("nonexistent", "123456", "NewPass123!")
        self.assertFalse(result["success"])
        self.assertEqual(result["code"], "INVALID_CODE")

    def test_reset_weak_password_fails(self):
        """新密码强度不足时返回 WEAK_PASSWORD。"""
        self._setup_approved_request_with_code("777777")
        result = reset_password_with_code(self.user.userName, "777777", "short")
        self.assertFalse(result["success"])
        self.assertEqual(result["code"], "WEAK_PASSWORD")


@pytest.mark.security
class PasswordResetSessionRevocationTest(TransactionTestCase):
    """密码重置后强制吊销全部既有会话。"""

    def setUp(self):
        """清空缓存并准备申请用户与审批管理员。"""
        cache.clear()
        self.user = _create_user("reset_revoke_user")
        self.admin = _create_user("reset_revoke_admin", email="admin4@reset-test.local")

    def tearDown(self):
        """清理缓存，避免影响其他用例。"""
        cache.clear()

    def test_reset_revokes_all_user_sessions(self):
        """重置密码后所有登录设备均被吊销且原因为密码重置。"""
        req = PasswordResetRequest.objects.create(
            user=self.user,
            status=PasswordResetRequest.STATUS_APPROVED,
            expires_at=timezone.now() + timedelta(hours=24),
            email_code_sent_at=timezone.now(),
            approved_by=self.admin,
        )
        s1 = _create_login_device(self.user)
        s2 = _create_login_device(self.user)
        cache.set(
            f"{CACHE_KEY_PASSWORD_RESET_EMAIL}:{self.user.id}",
            {"code": "888888", "created_at": 0},
            600,
        )
        result = reset_password_with_code(self.user.userName, "888888", "NewPass123!")
        self.assertTrue(result["success"])
        s1.refresh_from_db()
        s2.refresh_from_db()
        self.assertIsNotNone(s1.revoked_at)
        self.assertIsNotNone(s2.revoked_at)
        self.assertEqual(s1.revoked_reason, UserLoginDevice.REVOKED_BY_PASSWORD_RESET)
        self.assertEqual(s2.revoked_reason, UserLoginDevice.REVOKED_BY_PASSWORD_RESET)


@pytest.mark.security
class PasswordResetEnumerationResistanceTest(TransactionTestCase):
    """防用户名枚举：失败路径不抛异常且错误面保持一致。"""

    def setUp(self):
        """清空缓存。"""
        cache.clear()

    def tearDown(self):
        """清理缓存，避免影响其他用例。"""
        cache.clear()

    def test_submit_nonexistent_user_no_exception(self):
        """提交不存在用户的申请不抛异常。"""
        try:
            submit_password_reset_request("不存在用户", "no@such.user")
        except Exception:
            self.fail("submit_password_reset_request raised on nonexistent user")

    def test_submit_wrong_email_no_exception(self):
        """邮箱不匹配时提交申请不抛异常。"""
        user = _create_user("enum_user")
        try:
            submit_password_reset_request(user.realName, "wrong@email.com")
        except Exception:
            self.fail("submit_password_reset_request raised on wrong email")

    def test_reset_wrong_code_same_error_as_no_request(self):
        """验证码错误与用户不存在返回同一错误码。"""
        wrong_code_result = reset_password_with_code("nonexistent", "000000", "NewPass123!")
        self.assertEqual(wrong_code_result["code"], "INVALID_CODE")

    def test_reset_expired_request_same_error_surface(self):
        """申请过期时对外只暴露统一的 EXPIRED 错误面。"""
        user = _create_user("enum_expired_user")
        admin = _create_user("enum_expired_admin", email="admin5@reset-test.local")
        PasswordResetRequest.objects.create(
            user=user,
            status=PasswordResetRequest.STATUS_APPROVED,
            expires_at=timezone.now() - timedelta(hours=1),
            approved_by=admin,
        )
        cache.set(
            f"{CACHE_KEY_PASSWORD_RESET_EMAIL}:{user.id}",
            {"code": "999999", "created_at": 0},
            600,
        )
        result = reset_password_with_code(user.userName, "999999", "NewPass123!")
        self.assertEqual(result["code"], "EXPIRED")


@pytest.mark.security
class RevokeAllUserSessionsTest(TransactionTestCase):
    """批量吊销用户会话的计数与幂等约束。"""

    def test_revokes_all_active_sessions(self):
        """吊销全部活跃会话并返回吊销数量。"""
        user = _create_user("revoke_all_user")
        s1 = _create_login_device(user)
        s2 = _create_login_device(user)
        count = revoke_all_user_sessions(user.id, reason=UserLoginDevice.REVOKED_BY_PASSWORD_RESET)
        self.assertEqual(count, 2)
        s1.refresh_from_db()
        s2.refresh_from_db()
        self.assertIsNotNone(s1.revoked_at)
        self.assertIsNotNone(s2.revoked_at)
        self.assertEqual(s1.revoked_reason, UserLoginDevice.REVOKED_BY_PASSWORD_RESET)

    def test_no_active_sessions_returns_zero(self):
        """没有活跃会话时返回 0。"""
        user = _create_user("revoke_none_user")
        count = revoke_all_user_sessions(user.id, reason=UserLoginDevice.REVOKED_BY_PASSWORD_RESET)
        self.assertEqual(count, 0)

    def test_already_revoked_not_double_revoked(self):
        """已吊销的会话不被重复吊销，也不计入返回数量。"""
        user = _create_user("revoke_partial_user")
        s1 = _create_login_device(user)
        s2 = _create_login_device(user)
        UserLoginDevice.objects.filter(id=s1.id).update(
            revoked_at=timezone.now(), revoked_reason=UserLoginDevice.REVOKED_BY_LOGOUT
        )
        count = revoke_all_user_sessions(user.id, reason=UserLoginDevice.REVOKED_BY_PASSWORD_RESET)
        self.assertEqual(count, 1)
