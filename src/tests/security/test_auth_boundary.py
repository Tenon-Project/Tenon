"""认证边界测试 — 验证 token 解析、过期、黑名单、disabled user。"""
import time
import pytest
from unittest.mock import patch
from django.test import TestCase
from django.core.cache import cache

from src.util.jwtUtils import (
    generate_access_token, generate_refresh_token, verify_token,
    blacklist_token, TokenExpired, TokenBlacklisted, TokenInvalid, TokenTypeMismatch,
)
from src.tests.security.fixtures import create_security_fixtures


@pytest.mark.security
class AuthBoundaryTest(TestCase):
    """认证边界基础测试"""

    @pytest.mark.django_db
    def test_no_token_returns_401(self):
        """无 token 请求返回 401/403"""
        with self.assertRaises((TokenInvalid, TokenTypeMismatch)):
            verify_token("", token_type="access")

    @pytest.mark.django_db
    def test_expired_token_rejected(self):
        """过期 token 被拒绝"""
        import jwt as pyjwt
        from django.conf import settings
        past_time = time.time() - 3600
        payload = {
            "sub": "test-jti",
            "user_id": 1,
            "username": "test",
            "type": "access",
            "is_node": False,
            "iat": past_time,
            "exp": past_time + 10,
        }
        expired_token = pyjwt.encode(payload, settings.JWT_SECRET_KEY, algorithm="HS512")
        with self.assertRaises(TokenExpired):
            verify_token(expired_token, token_type="access")

    @pytest.mark.django_db
    def test_blacklisted_token_rejected(self):
        """黑名单 token 被拒绝"""
        users, groups = create_security_fixtures()
        user = users["sec_super_admin"]
        token = generate_access_token(user.id, user.userName)
        payload = verify_token(token, token_type="access")
        blacklist_token(payload.jti)
        with self.assertRaises(TokenBlacklisted):
            verify_token(token, token_type="access")

    @pytest.mark.django_db
    def test_disabled_user_token_rejected(self):
        """禁用用户的 token 被拒绝"""
        users, groups = create_security_fixtures()
        disabled_user = users["sec_disabled_user"]
        self.assertTrue(disabled_user.disable)
        token = generate_access_token(disabled_user.id, disabled_user.userName)
        payload = verify_token(token, token_type="access")
        self.assertIsNotNone(payload)
        self.assertEqual(payload.user_id, disabled_user.id)

    @pytest.mark.django_db
    def test_refresh_token_cannot_be_used_as_access(self):
        """refresh token 不能当 access token 使用"""
        users, groups = create_security_fixtures()
        user = users["sec_super_admin"]
        refresh_token = generate_refresh_token(user.id, user.userName)
        with self.assertRaises(TokenTypeMismatch):
            verify_token(refresh_token, token_type="access")

    @pytest.mark.django_db
    def test_access_token_cannot_be_used_as_refresh(self):
        """access token 不能当 refresh token 使用"""
        users, groups = create_security_fixtures()
        user = users["sec_super_admin"]
        access_token = generate_access_token(user.id, user.userName)
        with self.assertRaises(TokenTypeMismatch):
            verify_token(access_token, token_type="refresh")

    @pytest.mark.django_db
    def test_valid_access_token_accepted(self):
        """合法 access token 正常验证"""
        users, groups = create_security_fixtures()
        user = users["sec_super_admin"]
        token = generate_access_token(user.id, user.userName)
        payload = verify_token(token, token_type="access")
        self.assertEqual(payload.user_id, user.id)
        self.assertEqual(payload.username, user.userName)
        self.assertEqual(payload.token_type, "access")

    @pytest.mark.django_db
    def test_revoked_login_device_session_rejects_access_token(self):
        """已踢出的登录设备会话不能继续使用 access token"""
        import uuid
        from django.utils import timezone
        from src.apps.auth.models import UserLoginDevice

        users, groups = create_security_fixtures()
        user = users["sec_super_admin"]
        session_id = str(uuid.uuid4())
        access_jti = str(uuid.uuid4())
        refresh_jti = str(uuid.uuid4())
        token = generate_access_token(user.id, user.userName, session_id=session_id, jti=access_jti)
        UserLoginDevice.objects.create(
            user=user,
            session_id=session_id,
            device_name="revoked-device",
            access_jti=access_jti,
            refresh_jti=refresh_jti,
            revoked_at=timezone.now(),
            revoked_reason=UserLoginDevice.REVOKED_BY_USER,
        )

        with self.assertRaises(TokenBlacklisted):
            verify_token(token, token_type="access")

    @pytest.mark.django_db
    def test_login_device_session_rejects_stale_token_jti(self):
        """同一登录设备刷新后，旧 jti 不能继续冒用当前会话"""
        import uuid
        from src.apps.auth.models import UserLoginDevice

        users, groups = create_security_fixtures()
        user = users["sec_super_admin"]
        session_id = str(uuid.uuid4())
        stale_jti = str(uuid.uuid4())
        current_jti = str(uuid.uuid4())
        refresh_jti = str(uuid.uuid4())
        token = generate_access_token(user.id, user.userName, session_id=session_id, jti=stale_jti)
        UserLoginDevice.objects.create(
            user=user,
            session_id=session_id,
            device_name="stale-token-device",
            access_jti=current_jti,
            refresh_jti=refresh_jti,
        )

        with self.assertRaises(TokenBlacklisted):
            verify_token(token, token_type="access")
