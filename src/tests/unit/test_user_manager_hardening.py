"""用户管理加固回归：节点令牌缓存清理、审计缓冲、密码会话撤销与唯一约束。"""

import uuid
from unittest.mock import patch

from django.core.cache import cache
from django.db import IntegrityError, transaction
from django.test import override_settings

from src.apps.audit.models import Audit
from src.apps.auth.models import UserLoginDevice
from src.apps.user_manager.models import User
from src.apps.user_manager.util.userUtils import (
    verify_username_and_password,
    write_user_new_password_to_database,
)
from src.tests.base import BaseTestCase
from src.util.passwordUtils import encrypt_password


@override_settings(
    CACHES={"default": {"BACKEND": "django.core.cache.backends.locmem.LocMemCache"}},
    CHANNEL_LAYERS={"default": {"BACKEND": "channels.layers.InMemoryChannelLayer"}},
)
class UserManagerHardeningTests(BaseTestCase):
    """用户管理安全加固行为测试。"""

    def test_delete_user_removes_created_node_token_cache_after_commit(self):
        """删除用户后其名下节点的 token 缓存随事务提交被清理。"""
        owner = self.create_user("node_owner_for_delete")
        node = self.create_node("owned-delete-node", creator=owner)
        cache.set(f"node_token_{node.uuid}", "cached-token", timeout=300)

        self.auth_client(self.admin_token)
        with patch("src.apps.user_manager.api.user_manager.verify_otp_for_request", return_value=True), \
                self.captureOnCommitCallbacks(execute=True):
            response = self.client.delete(f"/api/users/{owner.id}?code=123456")

        self.assertEqual(response.status_code, 200)
        self.assertFalse(User.objects.filter(id=owner.id).exists())
        self.assertFalse(node.__class__.objects.filter(uuid=node.uuid).exists())
        self.assertIsNone(cache.get(f"node_token_{node.uuid}"))

    def test_set_user_info_buffers_audit_until_all_validations_pass(self):
        """校验未全部通过时审计写入被缓冲，不留下半程记录。"""
        target = self.create_user("buffered_audit_target")
        self.auth_client(self.admin_token)

        response = self.client.put(
            f"/api/users/{target.id}",
            {"data": {"userName": "buffered_audit_new", "groupIds": [999999]}},
            format="json",
        )

        self.assertEqual(response.status_code, 200)
        target.refresh_from_db()
        self.assertEqual(target.userName, "buffered_audit_target")
        self.assertFalse(Audit.objects.filter(action="修改用户名", content__contains="buffered_audit_new").exists())

    def test_password_helpers_require_user_instance_and_revoke_sessions(self):
        """密码辅助函数要求用户实例，改密后既有会话被撤销。"""
        target = self.create_user("password_helper_target")
        session = UserLoginDevice.objects.create(
            user=target,
            session_id=uuid.uuid4(),
            device_name="测试设备",
            access_jti="access-jti",
            refresh_jti="refresh-jti",
        )

        self.assertTrue(verify_username_and_password(target, "Test@123456"))
        self.assertFalse(verify_username_and_password(target.userName, "Test@123456"))

        with self.captureOnCommitCallbacks(execute=True):
            write_user_new_password_to_database(target, "NewPass@123456")

        target.refresh_from_db()
        session.refresh_from_db()
        self.assertTrue(verify_username_and_password(target, "NewPass@123456"))
        self.assertIsNotNone(session.revoked_at)
        self.assertEqual(session.revoked_reason, UserLoginDevice.REVOKED_BY_PASSWORD_RESET)

    def test_nullable_identity_fields_allow_multiple_empty_values_and_reject_duplicates(self):
        """可空身份字段允许多个空值，但重复实名/邮箱触发唯一约束。"""
        password_hash, salt1 = encrypt_password("Test@123456")
        User.objects.create(
            userName="identity_empty_one",
            realName=None,
            email=None,
            password=password_hash,
            passwordSalt=salt1,
            isNewUser=False,
        )
        password_hash, salt2 = encrypt_password("Test@123456")
        User.objects.create(
            userName="identity_empty_two",
            realName=None,
            email=None,
            password=password_hash,
            passwordSalt=salt2,
            isNewUser=False,
        )

        password_hash, salt3 = encrypt_password("Test@123456")
        User.objects.create(
            userName="identity_dup_one",
            realName="重复实名",
            email="identity-dup@example.com",
            password=password_hash,
            passwordSalt=salt3,
            isNewUser=False,
        )
        password_hash, salt4 = encrypt_password("Test@123456")
        with self.assertRaises(IntegrityError), transaction.atomic():
            User.objects.create(
                userName="identity_dup_two",
                realName="重复实名",
                email="identity-dup-2@example.com",
                password=password_hash,
                passwordSalt=salt4,
                isNewUser=False,
            )
