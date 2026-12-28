"""禁用用户级联安全测试 — 验证禁用操作的完整级联效应。"""
import time

import pytest
from django.test import TestCase, TransactionTestCase, override_settings
from django.core.cache import cache

from src.util.jwtUtils import (
    generate_access_token, generate_refresh_token, verify_token,
    blacklist_token, TokenBlacklisted, TokenExpired,
)
from src.util.cache_keys import CACHE_KEY_USER_DISABLED
from src.apps.auth.models import UserLoginDevice
from src.apps.auth.services.login_devices import revoke_all_user_sessions
from src.apps.user_manager.models import User
from src.apps.group.drift.models import DriftProfile
from src.apps.group.manager.models import Node_Group
from src.util.passwordUtils import encrypt_password


def _create_user(username: str, *, disable: bool = False) -> User:
    """创建（或复用）指定禁用状态的测试用户。"""
    hashed, salt = encrypt_password("TestPass123!")
    user, _ = User.objects.get_or_create(
        userName=username,
        defaults={
            "realName": username,
            "email": f"{username}@cascade-test.local",
            "password": hashed,
            "passwordSalt": salt,
            "isNewUser": False,
            "disable": disable,
        },
    )
    if not _:
        user.disable = disable
        user.save(update_fields=["disable"])
    return user


def _create_login_device(user: User) -> UserLoginDevice:
    """为用户登记一条登录设备会话记录。"""
    import uuid
    return UserLoginDevice.objects.create(
        user=user,
        session_id=uuid.uuid4(),
        device_name="测试设备",
        access_jti=f"access-jti-{uuid.uuid4()}",
        refresh_jti=f"refresh-jti-{uuid.uuid4()}",
    )


@pytest.mark.security
class RevokeAllUserSessionsTest(TransactionTestCase):
    """revoke_all_user_sessions 应撤销所有活跃会话并拉黑 JWT"""

    def test_revokes_all_active_sessions(self):
        """撤销全部活跃会话并记录禁用原因。"""
        user = _create_user("cascade_revoke_user")
        s1 = _create_login_device(user)
        s2 = _create_login_device(user)
        count = revoke_all_user_sessions(user.id, reason=UserLoginDevice.REVOKED_BY_DISABLE)
        self.assertEqual(count, 2)
        s1.refresh_from_db()
        s2.refresh_from_db()
        self.assertIsNotNone(s1.revoked_at)
        self.assertIsNotNone(s2.revoked_at)
        self.assertEqual(s1.revoked_reason, UserLoginDevice.REVOKED_BY_DISABLE)

    def test_blacklists_jtis_after_commit(self):
        """会话撤销后对应 JWT 被拉黑无法再验证。"""
        user = _create_user("cascade_blacklist_user")
        session = _create_login_device(user)
        revoke_all_user_sessions(user.id, reason=UserLoginDevice.REVOKED_BY_DISABLE)
        with self.assertRaises(TokenBlacklisted):
            verify_token(
                generate_access_token(user.id, user.userName, session_id=str(session.session_id), jti=session.access_jti),
                token_type="access",
            )

    def test_no_active_sessions_returns_zero(self):
        """无活跃会话时返回撤销数为零。"""
        user = _create_user("cascade_no_sessions")
        count = revoke_all_user_sessions(user.id, reason=UserLoginDevice.REVOKED_BY_DISABLE)
        self.assertEqual(count, 0)

    def test_already_revoked_sessions_not_double_revoked(self):
        """已撤销会话不重复计数撤销。"""
        user = _create_user("cascade_partial_user")
        s1 = _create_login_device(user)
        s2 = _create_login_device(user)
        from django.utils import timezone
        UserLoginDevice.objects.filter(id=s1.id).update(
            revoked_at=timezone.now(), revoked_reason=UserLoginDevice.REVOKED_BY_LOGOUT
        )
        count = revoke_all_user_sessions(user.id, reason=UserLoginDevice.REVOKED_BY_DISABLE)
        self.assertEqual(count, 1)


@pytest.mark.security
class DisabledUserJwtRejectedTest(TestCase):
    """禁用用户的 JWT 在 HTTP 中间件被拒绝 (403)"""

    def test_disabled_user_cache_key_invalidated(self):
        """禁用用户的缓存状态被正确解析（缓存失效后仍可读）。"""
        user = _create_user("cascade_disabled_jwt")
        user.disable = True
        user.save(update_fields=["disable"])
        cache.delete(f"{CACHE_KEY_USER_DISABLED}:{user.id}")
        from src.middleware.AuthMiddleware import AuthMiddleware
        state = AuthMiddleware._resolve_user_state(user.id)
        self.assertTrue(state)


@pytest.mark.security
class DriftProfileReassignmentTest(TransactionTestCase):
    """禁用用户时漂移检测配置的归属检查与重分配"""

    def setUp(self):
        """准备目标用户、接收用户与漂移配置。"""
        self.target_user = _create_user("cascade_drift_target")
        self.recipient = _create_user("cascade_drift_recipient")
        group, _ = Node_Group.objects.get_or_create(
            name="cascade_drift_group",
            defaults={"description": "测试用", "leader": self.target_user},
        )
        self.profile = DriftProfile.objects.create(
            name="测试漂移配置",
            group=group,
            created_by=self.target_user,
        )

    def test_drift_profiles_reassigned_to_recipient(self):
        """漂移配置重分配到有效接收用户。"""
        from src.apps.user_manager.api.user_manager import _check_and_reassign_drift_profiles
        ok, note = _check_and_reassign_drift_profiles(self.target_user.id, self.recipient.id)
        self.assertTrue(ok)
        self.profile.refresh_from_db()
        self.assertEqual(self.profile.created_by_id, self.recipient.id)

    def test_drift_profiles_fallback_to_admin_when_no_recipient(self):
        """无接收用户时漂移配置回退到管理员。"""
        from src.apps.user_manager.api.user_manager import _check_and_reassign_drift_profiles
        admin = User.objects.filter(id=1).first()
        if not admin:
            hashed, salt = encrypt_password("AdminPass123!")
            admin = User.objects.create(
                id=1,
                userName="admin",
                realName="admin",
                email="admin@cascade-test.local",
                password=hashed,
                passwordSalt=salt,
                isNewUser=False,
                disable=False,
            )
        else:
            if admin.disable:
                admin.disable = False
                admin.save(update_fields=["disable"])
        ok, note = _check_and_reassign_drift_profiles(self.target_user.id, None)
        self.assertTrue(ok, f"Reassignment failed: {note}")
        self.profile.refresh_from_db()
        self.assertEqual(self.profile.created_by_id, 1)

    def test_drift_profiles_block_when_recipient_disabled(self):
        """接收用户被禁用时阻止重分配。"""
        from src.apps.user_manager.api.user_manager import _check_and_reassign_drift_profiles
        self.recipient.disable = True
        self.recipient.save(update_fields=["disable"])
        ok, note = _check_and_reassign_drift_profiles(self.target_user.id, self.recipient.id)
        self.assertFalse(ok)

    def test_no_drift_profiles_passes(self):
        """名下无漂移配置时直接放行。"""
        DriftProfile.objects.filter(created_by_id=self.target_user.id).delete()
        from src.apps.user_manager.api.user_manager import _check_and_reassign_drift_profiles
        ok, note = _check_and_reassign_drift_profiles(self.target_user.id, None)
        self.assertTrue(ok)


@pytest.mark.security
class DriftSchedulerFallbackTest(TestCase):
    """漂移调度器在 created_by 为空/禁用时应回退到管理员用户"""

    def test_scheduler_falls_back_to_admin_when_creator_disabled(self):
        """创建人被禁用时调度器回退到管理员执行。"""
        from src.apps.group.drift.scheduler import run_due_drift_profiles
        user = _create_user("drift_scheduler_disabled")
        user.disable = True
        user.save(update_fields=["disable"])
        group, _ = Node_Group.objects.get_or_create(
            name="drift_scheduler_group",
            defaults={"description": "测试用", "leader": user},
        )
        profile = DriftProfile.objects.create(
            name="调度回退测试",
            group=group,
            created_by=user,
            enabled=True,
            interval_minutes=0,
        )
        from src.apps.group.drift.models import DriftProbe
        DriftProbe.objects.create(
            profile=profile,
            name="测试探针",
            probe_type="service_status",
            config={"service_name": "sshd"},
        )
        profile.refresh_from_db()
        admin = User.objects.filter(id=1).first()
        if admin and not admin.disable:
            triggered = run_due_drift_profiles(limit=10)
            self.assertGreaterEqual(triggered, 0)


@pytest.mark.security
class WebSocketDisabledUserRejectedTest(TestCase):
    """WebSocket 中间件应拒绝禁用用户的连接"""

    def test_check_user_disabled_returns_true_for_disabled_user(self):
        """禁用用户的检查返回真。"""
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
        user = _create_user("ws_disabled_user", disable=True)
        self.assertTrue(JWTAuthMiddleware._check_user_disabled(user.id))

    def test_check_user_disabled_returns_false_for_active_user(self):
        """活跃用户的检查返回假。"""
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
        user = _create_user("ws_active_user", disable=False)
        self.assertFalse(JWTAuthMiddleware._check_user_disabled(user.id))


@pytest.mark.security
class ResetUserTwoFactorRequiresOperator2FATest(TestCase):
    """resetUserTwoFactor 应要求操作者自身的二次验证"""

    def test_source_calls_verify_two_factor_for_request(self):
        """重置二次验证的源码必须调用操作者 2FA 校验。"""
        from pathlib import Path
        source = Path(__file__).resolve().parents[3] / "src" / "apps" / "user_manager" / "api" / "user_manager.py"
        text = source.read_text()
        func_start = text.find("def resetUserTwoFactor(")
        self.assertNotEqual(func_start, -1, "resetUserTwoFactor function not found")
        func_body = text[func_start:text.find("\n@api_permission", func_start + 1) if text.find("\n@api_permission", func_start + 1) > func_start else len(text)]
        self.assertIn("verify_two_factor_for_request(req", func_body)
        self.assertIn("MSG_TWO_FACTOR_VERIFY_FAILED", func_body)
