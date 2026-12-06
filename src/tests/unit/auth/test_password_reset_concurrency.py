"""密码重置并发与越权测试。"""
import uuid
from unittest.mock import patch

import pytest
from django.test import TestCase, override_settings
from django.core.cache import cache
from django.utils import timezone

from src.apps.auth.models import PasswordResetRequest
from src.apps.auth.services.password_reset import (
    approve_password_reset_request,
    reject_password_reset_request,
    submit_password_reset_request,
)
from src.tests.base import BaseTestCase


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class PasswordResetConcurrencyTest(BaseTestCase):
    """密码重置并发场景测试"""

    def test_double_approve_only_succeeds_once(self):
        """同一请求被并发审批两次，仅一次成功"""
        user = self.create_user("reset_concurrent", email="reset@test.com")
        req = PasswordResetRequest.objects.create(
            user=user,
            status=PasswordResetRequest.STATUS_PENDING,
            expires_at=timezone.now() + timezone.timedelta(hours=24),
        )

        with patch("src.apps.auth.services.password_reset._send_password_reset_email", return_value=True):
            r1 = approve_password_reset_request(str(req.id), self.admin_user.id)
            r2 = approve_password_reset_request(str(req.id), self.admin_user.id)

        successes = sum(1 for r in [r1, r2] if r["success"])
        failures = sum(1 for r in [r1, r2] if not r["success"])
        self.assertEqual(successes, 1)
        self.assertEqual(failures, 1)

    def test_approve_then_reject_fails(self):
        """审批后不能再拒绝"""
        user = self.create_user("reset_approve_reject", email="ar@test.com")
        req = PasswordResetRequest.objects.create(
            user=user,
            status=PasswordResetRequest.STATUS_PENDING,
            expires_at=timezone.now() + timezone.timedelta(hours=24),
        )

        with patch("src.apps.auth.services.password_reset._send_password_reset_email", return_value=True):
            approve_password_reset_request(str(req.id), self.admin_user.id)
        result = reject_password_reset_request(str(req.id), self.admin_user.id)
        self.assertFalse(result["success"])
        self.assertEqual(result["code"], "INVALID_STATUS")

    def test_reject_then_approve_fails(self):
        """拒绝后不能再审批"""
        user = self.create_user("reset_reject_approve", email="ra@test.com")
        req = PasswordResetRequest.objects.create(
            user=user,
            status=PasswordResetRequest.STATUS_PENDING,
            expires_at=timezone.now() + timezone.timedelta(hours=24),
        )

        reject_password_reset_request(str(req.id), self.admin_user.id)
        with patch("src.apps.auth.services.password_reset._send_password_reset_email", return_value=True):
            result = approve_password_reset_request(str(req.id), self.admin_user.id)
        self.assertFalse(result["success"])
        self.assertEqual(result["code"], "INVALID_STATUS")


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class PasswordResetUnauthorizedTest(BaseTestCase):
    """密码重置越权场景测试"""

    def test_approve_nonexistent_request(self):
        """审批不存在的请求返回 NOT_FOUND"""
        fake_id = str(uuid.uuid4())
        result = approve_password_reset_request(fake_id, self.admin_user.id)
        self.assertFalse(result["success"])
        self.assertEqual(result["code"], "NOT_FOUND")

    def test_reject_nonexistent_request(self):
        """拒绝不存在的请求返回 NOT_FOUND"""
        fake_id = str(uuid.uuid4())
        result = reject_password_reset_request(fake_id, self.admin_user.id)
        self.assertFalse(result["success"])
        self.assertEqual(result["code"], "NOT_FOUND")

    def test_approve_expired_request(self):
        """审批过期请求返回 EXPIRED"""
        user = self.create_user("reset_expired", email="exp@test.com")
        req = PasswordResetRequest.objects.create(
            user=user,
            status=PasswordResetRequest.STATUS_PENDING,
            expires_at=timezone.now() - timezone.timedelta(hours=1),
        )
        with patch("src.apps.auth.services.password_reset._send_password_reset_email", return_value=True):
            result = approve_password_reset_request(str(req.id), self.admin_user.id)
        self.assertFalse(result["success"])
        self.assertEqual(result["code"], "EXPIRED")

    def test_submit_with_wrong_realname_does_not_create_request(self):
        """使用错误姓名提交重置不创建请求"""
        self.create_user("reset_name", email="name@test.com", realName="RealName")
        submit_password_reset_request("WrongName", "name@test.com")
        self.assertFalse(PasswordResetRequest.objects.exists())

    def test_submit_with_wrong_email_does_not_create_request(self):
        """使用错误邮箱提交重置不创建请求"""
        self.create_user("reset_email", email="correct@test.com", realName="TestUser")
        submit_password_reset_request("TestUser", "wrong@test.com")
        self.assertFalse(PasswordResetRequest.objects.exists())

    def test_submit_for_disabled_user_does_not_create_request(self):
        """为禁用用户提交重置不创建请求"""
        self.create_user("reset_disabled", email="dis@test.com", disable=True)
        submit_password_reset_request("reset_disabled", "dis@test.com")
        self.assertFalse(PasswordResetRequest.objects.exists())

    def test_duplicate_pending_request_not_created(self):
        """已有待审批请求时不重复创建"""
        user = self.create_user("reset_dup", email="dup@test.com", realName="DupUser")
        submit_password_reset_request("DupUser", "dup@test.com")
        submit_password_reset_request("DupUser", "dup@test.com")
        self.assertEqual(PasswordResetRequest.objects.filter(user=user).count(), 1)
