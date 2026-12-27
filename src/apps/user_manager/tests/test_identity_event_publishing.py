"""P1-13 删除用户与密码重置场景的身份事件发布链测试。

此前仅登出与禁用账户会发送 ``identity.user_sessions_revoked``。本文件验证
删除用户、管理员重置密码与自助改密同样吊销会话并记录该事件，同时覆盖扩展后
reason 契约的正反向校验。
"""
from __future__ import annotations

from unittest.mock import patch

from django.test import RequestFactory, TestCase
from rest_framework.request import Request as DrfRequest
from rest_framework.parsers import JSONParser

from src.tests.base import BaseTestCase

from src.apps.auth.models import UserLoginDevice, UserSessionRevocationEvent
from src.apps.core.contracts.identity_events import USER_SESSION_REVOCATION_REASONS


def _make_logged_in_device(user_id: int, device_name: str) -> UserLoginDevice:
    """创建一条活跃登录设备记录，用于验证会话吊销。

    Args:
        user_id: 所属用户 ID。
        device_name: 用于构造测试令牌标识的设备名称。

    Returns:
        创建的活跃 ``UserLoginDevice`` 记录。
    """
    return UserLoginDevice.objects.create(
        user_id=user_id,
        device_name=device_name,
        access_jti=f"acc-{device_name}",
        refresh_jti=f"ref-{device_name}",
        user_agent="pytest-agent",
        revoked_at=None,
    )


class ReasonContractTests(TestCase):
    """会话吊销原因集合的正反向契约测试。"""

    def test_new_reasons_are_accepted_by_contract(self):
        """验证契约包含 logout、disable、deleted 与 password_reset。"""
        self.assertEqual(
            USER_SESSION_REVOCATION_REASONS,
            frozenset({"logout", "disable", "deleted", "password_reset"}),
        )

    def test_unknown_reason_is_still_rejected(self):
        """验证未识别的吊销原因仍抛出 ValueError。"""
        from src.apps.auth.services.session_revocation_events import record_user_sessions_revoked

        with self.assertRaises(ValueError):
            record_user_sessions_revoked(user_id=1, reason="bogus")


class DeleteUserEventTests(BaseTestCase):
    """验证删除用户发出 ``reason=deleted`` 的吊销事件。"""

    def test_delete_user_records_deleted_event(self):
        """验证删除用户会清理活跃设备并记录 deleted 事件。"""
        from src.apps.user_manager.api.user_manager import delUser
        from src.apps.user_manager.models import User

        target = User.objects.create(
            userName="delete-target",
            password="x",
            passwordSalt="s",
        )
        device = _make_logged_in_device(target.id, "device-delete-target")
        request = DrfRequest(
            RequestFactory().delete(f"/api/user_manager/users/{target.id}?code=123456"),
            parsers=[JSONParser()],
        )
        request.principal = None

        with (
            patch("src.apps.permission_manager.util.api_permission.get_user_id_from_request", return_value=self.admin_user.id),
            patch("src.apps.permission_manager.util.api_permission.get_user_by_id", return_value=self.admin_user),
            patch("src.apps.auth.service.is_super_admin_user", return_value=True),
            patch("src.apps.user_manager.api.user_manager.get_user_id_from_request", return_value=self.admin_user.id),
            patch("src.apps.user_manager.api.user_manager.verify_otp_for_request", return_value=True),
            patch("src.apps.core.authz.service.default_authorization_service.is_group_superuser", return_value=False),
        ):
            response = delUser(request, user_id=target.id)

        self.assertEqual(response.status_code, 200)
        self.assertFalse(User.objects.filter(id=target.id).exists())
        event = UserSessionRevocationEvent.objects.filter(
            user_id=target.id, reason=UserSessionRevocationEvent.REASON_DELETED,
        ).first()
        self.assertIsNotNone(event)
        # 删除流程按外键级联清除在册设备会话（等效全量吊销）。
        self.assertFalse(UserLoginDevice.objects.filter(id=device.id).exists())


class AdminPasswordResetEventTests(BaseTestCase):
    """验证管理员重置密码发出 ``password_reset`` 并吊销全部会话。"""

    def test_admin_password_reset_records_event_and_revokes_devices(self):
        """验证管理员重置密码记录事件并吊销活跃设备。"""
        from src.apps.user_manager.api.user_manager import setUserInfo
        from src.apps.user_manager.models import User

        target = User.objects.create(
            userName="reset-target",
            password="old",
            passwordSalt="s",
        )
        device = _make_logged_in_device(target.id, "device-reset-target")
        http_request = RequestFactory().post(
            f"/api/user_manager/users/{target.id}",
            data={"newPassword": "NewPassw0rd!"},
            content_type="application/json",
        )
        request = DrfRequest(http_request, parsers=[JSONParser()])
        request.validated_data = {"data": {"password": "NewPassw0rd!"}}
        request.principal = None

        with (
            patch("src.apps.permission_manager.util.api_permission.get_user_id_from_request", return_value=self.admin_user.id),
            patch("src.apps.permission_manager.util.api_permission.get_user_by_id", return_value=self.admin_user),
            patch("src.apps.auth.service.is_super_admin_user", return_value=True),
            patch("src.apps.user_manager.api.user_manager.get_user_id_from_request", return_value=self.admin_user.id),
            patch("src.apps.user_manager.api.user_manager.resolve_current_user", return_value=(self.admin_user, None)),
            patch("src.apps.user_manager.api.user_manager.verify_otp_for_request", return_value=True),
            patch(
                "src.apps.user_manager.api.user_manager.read_transport_password",
                return_value="NewPassw0rd!",
            ),
            patch("src.apps.user_manager.api.user_manager.write_user_new_password_to_database"),
        ):
            response = setUserInfo(request, user_id=target.id)

        self.assertEqual(response.status_code, 200)
        event = UserSessionRevocationEvent.objects.filter(
            user_id=target.id, reason=UserSessionRevocationEvent.REASON_PASSWORD_RESET,
        ).first()
        self.assertIsNotNone(event)
        device.refresh_from_db()
        self.assertIsNotNone(device.revoked_at)


class UnauthorizedUserRejectionTests(BaseTestCase):
    """验证无权用户无法删除他人或重置他人密码。"""

    def test_regular_user_cannot_delete_other_user(self):
        """验证普通用户删除他人被 403 拒绝且不产生事件。"""
        from src.apps.user_manager.api.user_manager import delUser
        from src.apps.user_manager.models import User
        from rest_framework.parsers import JSONParser
        from rest_framework.request import Request as DrfRequest

        other = User.objects.create(
            userName="delete-victim", password="x", passwordSalt="s",
        )
        request = DrfRequest(
            RequestFactory().delete(f"/api/user_manager/users/{other.id}?code=123456"),
            parsers=[JSONParser()],
        )
        request.principal = None

        with (
            patch("src.apps.permission_manager.util.api_permission.get_user_id_from_request", return_value=self.regular_user.id),
            patch("src.apps.permission_manager.util.api_permission.get_user_by_id", return_value=self.regular_user),
            patch("src.apps.auth.service.is_super_admin_user", return_value=False),
            patch(
                "src.apps.permission_manager.util.api_permission.default_authorization_service.check_user_permission",
                return_value=False,
            ),
        ):
            response = delUser(request, user_id=other.id)

        self.assertEqual(response.status_code, 403)
        self.assertTrue(User.objects.filter(id=other.id).exists())
        self.assertFalse(
            UserSessionRevocationEvent.objects.filter(user_id=other.id).exists(),
        )

    def test_regular_user_cannot_reset_other_user_password(self):
        """验证普通用户重置他人密码被 403 拒绝且不产生吊销与事件。"""
        from src.apps.user_manager.api.user_manager import setUserInfo
        from src.apps.user_manager.models import User
        from rest_framework.parsers import JSONParser
        from rest_framework.request import Request as DrfRequest

        other = User.objects.create(
            userName="reset-victim", password="old", passwordSalt="s",
        )
        device = _make_logged_in_device(other.id, "victim-device")
        http_request = RequestFactory().post(
            f"/api/user_manager/users/{other.id}",
            data={"data": {"password": "NewPassw0rd!"}},
            content_type="application/json",
        )
        request = DrfRequest(http_request, parsers=[JSONParser()])
        request.validated_data = {"data": {"password": "NewPassw0rd!"}}
        request.principal = None

        with (
            patch("src.apps.permission_manager.util.api_permission.get_user_id_from_request", return_value=self.regular_user.id),
            patch("src.apps.permission_manager.util.api_permission.get_user_by_id", return_value=self.regular_user),
            patch("src.apps.auth.service.is_super_admin_user", return_value=False),
            patch(
                "src.apps.permission_manager.util.api_permission.default_authorization_service.check_user_permission",
                return_value=False,
            ),
        ):
            response = setUserInfo(request, user_id=other.id)

        self.assertEqual(response.status_code, 403)
        device.refresh_from_db()
        self.assertIsNone(device.revoked_at)
        self.assertFalse(
            UserSessionRevocationEvent.objects.filter(user_id=other.id).exists(),
        )


class SelfPasswordChangeEventTests(BaseTestCase):
    """验证自助改密发出 ``password_reset`` 并吊销全部会话。"""

    def _request(self, payload: dict) -> object:
        """构造携带已校验改密载荷的 POST 请求。

        Args:
            payload: 包含新旧密码与验证码的字典。

        Returns:
            附加了 ``validated_data`` 的 Django WSGIRequest 对象。
        """
        request = RequestFactory().post(
            "/api/user/password", data=payload, content_type="application/json",
        )
        request.validated_data = {"data": payload}
        return request

    def test_self_password_change_records_event_and_revokes_devices(self):
        """验证自助改密记录事件并吊销活跃设备。"""
        from src.apps.user_manager.api.userInfo import setPassword

        device = _make_logged_in_device(self.regular_user.id, "device-self-change")
        request = self._request({
            "oldPassword": "Test@123456",
            "newPassword": "NewPassw0rd!",
            "code": "123456",
        })

        with (
            patch("src.apps.user_manager.api.userInfo.resolve_current_user", return_value=(self.regular_user, None)),
            patch(
                "src.apps.user_manager.api.userInfo.read_transport_password",
                side_effect=[b"Test@123456", b"NewPassw0rd!"],
            ),
            patch("src.apps.user_manager.api.userInfo.verify_two_factor", return_value=True),
            patch("src.apps.user_manager.api.userInfo.verifyPasswordRules", return_value=(True, "")),
            patch("src.apps.user_manager.api.userInfo.verify_username_and_password", return_value=True),
            patch("src.apps.user_manager.api.userInfo.write_user_new_password_to_database"),
        ):
            response = setPassword(request)

        self.assertEqual(response.status_code, 200)
        event = UserSessionRevocationEvent.objects.filter(
            user_id=self.regular_user.id,
            reason=UserSessionRevocationEvent.REASON_PASSWORD_RESET,
        ).first()
        self.assertIsNotNone(event)
        device.refresh_from_db()
        self.assertIsNotNone(device.revoked_at)
