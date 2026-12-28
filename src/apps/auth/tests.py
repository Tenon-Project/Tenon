import base64
import json
import hmac
import hashlib
import time
import uuid
from unittest.mock import patch
from django.test import override_settings, TransactionTestCase
from src.util.cache_keys import CACHE_KEY_BIND_OTP_EMAIL, CACHE_KEY_UNBIND_OTP_EMAIL
from src.util.jwtUtils import generate_access_token, generate_refresh_token
from src.util.passwordUtils import encrypt_password
from src.tests.base import BaseTestCase, TransactionBaseTestCase, encrypt_transport_password


def run_async(coro):
    """在新建的事件循环中同步运行协程。

    Args:
        coro: 待执行的协程对象。

    Returns:
        协程执行结果。
    """
    import asyncio
    loop = asyncio.new_event_loop()
    try:
        return loop.run_until_complete(coro)
    finally:
        loop.close()
        asyncio.set_event_loop(asyncio.new_event_loop())


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class AuthPublicTests(BaseTestCase):
    """公开认证接口测试。"""

    def test_public_key_returns_mlkem_bundle(self):
        """验证公钥接口返回 ML-KEM-1024 公钥包。"""
        resp = self.client.get('/api/auth/public-key')
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 1)
        self.assertEqual(self._get_message_text(data), 'success')
        bundle = data['data']
        self.assertEqual(bundle['algorithm'], 'ML-KEM-1024+HKDF-SHA384+AES-256-GCM')
        self.assertEqual(bundle['envelope_version'], 'pqc1')
        self.assertTrue(bundle['key_id'])
        decoded = base64.b64decode(bundle['public_key'], validate=True)
        # ML-KEM-1024 公钥固定 1568 字节；PEM 头尾不再是接口契约。
        self.assertEqual(len(decoded), 1568)


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class AuthLoginTests(BaseTestCase):
    """用户登录流程与设备会话上限测试。"""

    def setUp(self):
        """创建登录测试所需的启用与禁用用户。"""
        super().setUp()
        from src.apps.user_manager.models import User
        from src.apps.permission_manager.models import PermissionGroup, UserGroupMembership
        group, _ = PermissionGroup.objects.get_or_create(
            key='login_test_group',
            defaults={'name': '登录测试组', 'disable': False, 'builtin': False, 'weight': 200},
        )
        pwd_hash, pwd_salt = encrypt_password('LoginTest@123')
        self.login_user = User.objects.create(
            userName='logintest',
            realName='Login Test',
            email='logintest@test.com',
            password=pwd_hash,
            passwordSalt=pwd_salt,
            disable=False,
        )
        UserGroupMembership.objects.get_or_create(
            user=self.login_user, group=group, context_hash='global', defaults={'contexts': {}},
        )
        disabled_hash, disabled_salt = encrypt_password('Disabled@123')
        self.disabled_user = User.objects.create(
            userName='disableduser',
            realName='Disabled User',
            email='disabled@test.com',
            password=disabled_hash,
            passwordSalt=disabled_salt,
            disable=True,
        )
        UserGroupMembership.objects.get_or_create(
            user=self.disabled_user, group=group, context_hash='global', defaults={'contexts': {}},
        )

    def test_login_success(self):
        """验证有效凭据返回 JWT 令牌对与用户信息。"""
        resp = self.client.post('/api/auth/login', {
            'username': 'logintest',
            'encrypted_password': encrypt_transport_password('LoginTest@123'),
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 1)
        self.assertEqual(self._get_message_text(data), '登录成功')
        self.assertIn('access', data['data'])
        self.assertIn('refresh', data['data'])
        self.assertIn('user', data['data'])
        self.assertEqual(data['data']['user']['userName'], 'logintest')

    def test_login_wrong_password(self):
        """验证密码错误返回 401 INVALID_CREDENTIALS。"""
        resp = self.client.post('/api/auth/login', {
            'username': 'logintest',
            'encrypted_password': encrypt_transport_password('WrongPassword@123'),
        }, format='json')
        self.assertEqual(resp.status_code, 401)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'INVALID_CREDENTIALS')

    def test_login_empty_fields(self):
        """验证登录字段缺失或为空返回 400 MISSING_FIELDS。"""
        resp = self.client.post('/api/auth/login', {
            'username': '',
            'password': '',
        }, format='json')
        self.assertEqual(resp.status_code, 400)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'MISSING_FIELDS')

        resp = self.client.post('/api/auth/login', {
            'username': 'logintest',
        }, format='json')
        self.assertEqual(resp.status_code, 400)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'MISSING_FIELDS')

    def test_login_disabled_user(self):
        """验证禁用用户登录返回 403 ACCOUNT_DISABLED。"""
        resp = self.client.post('/api/auth/login', {
            'username': 'disableduser',
            'encrypted_password': encrypt_transport_password('Disabled@123'),
        }, format='json')
        self.assertEqual(resp.status_code, 403)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'ACCOUNT_DISABLED')

    def test_login_over_device_limit_revokes_oldest_device(self):
        """验证超出 ``maxLoginDevices`` 时撤销最早的设备会话。"""
        from src.apps.auth.models import UserLoginDevice

        self.login_user.maxLoginDevices = 1
        self.login_user.save()
        first = self.client.post('/api/auth/login', {
            'username': 'logintest',
            'encrypted_password': encrypt_transport_password('LoginTest@123'),
            'device_name': 'first-device',
        }, format='json', REMOTE_ADDR='10.0.0.1')
        second = self.client.post('/api/auth/login', {
            'username': 'logintest',
            'encrypted_password': encrypt_transport_password('LoginTest@123'),
            'device_name': 'second-device',
        }, format='json', REMOTE_ADDR='10.0.0.2')

        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 200)
        first_access = first.json()['data']['access']
        second_access = second.json()['data']['access']
        self.assertEqual(UserLoginDevice.objects.filter(user=self.login_user, revoked_at__isnull=True).count(), 1)
        self.assertEqual(UserLoginDevice.objects.filter(user=self.login_user, revoked_reason=UserLoginDevice.REVOKED_BY_LIMIT).count(), 1)
        self.assertEqual(UserLoginDevice.objects.get(user=self.login_user, revoked_at__isnull=True).device_name, 'second-device')

        self.auth_client(token=first_access)
        revoked_resp = self.client.get('/api/users/me')
        self.assertEqual(revoked_resp.status_code, 401)
        self.assertEqual(revoked_resp.json()['code'], 'TOKEN_REVOKED')

    def test_login_same_ip_two_accounts_do_not_kick_each_other(self):
        """同一 IP 上两个账户先后登录，互不撤销对方会话。"""
        from src.apps.user_manager.models import User
        from src.apps.auth.models import UserLoginDevice

        pwd_hash, pwd_salt = encrypt_password('SecondUser@123')
        second_user = User.objects.create(
            userName='sameipsecond',
            realName='Same IP Second',
            email='sameipsecond@test.com',
            password=pwd_hash,
            passwordSalt=pwd_salt,
            disable=False,
        )
        first = self.client.post('/api/auth/login', {
            'username': 'logintest',
            'encrypted_password': encrypt_transport_password('LoginTest@123'),
            'device_name': 'first-account-device',
        }, format='json', REMOTE_ADDR='10.0.0.9')
        second = self.client.post('/api/auth/login', {
            'username': 'sameipsecond',
            'encrypted_password': encrypt_transport_password('SecondUser@123'),
            'device_name': 'second-account-device',
        }, format='json', REMOTE_ADDR='10.0.0.9')

        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 200)
        first_access = first.json()['data']['access']

        self.assertEqual(
            UserLoginDevice.objects.filter(user=self.login_user, revoked_at__isnull=True).count(), 1,
        )
        self.assertEqual(
            UserLoginDevice.objects.filter(user=second_user, revoked_at__isnull=True).count(), 1,
        )
        self.assertEqual(
            UserLoginDevice.objects.filter(revoked_reason=UserLoginDevice.REVOKED_BY_LIMIT).count(), 0,
        )

        # 前一个账户的会话在另一账户登录后依然可用。
        self.auth_client(token=first_access)
        still_valid = self.client.get('/api/users/me')
        self.assertEqual(still_valid.status_code, 200)

    def test_login_clears_stale_sessions_before_limit_check(self):
        """上限内新登录时，超过宽限期的僵尸会话按 expired 清出且不触发 limit 踢出。"""
        from datetime import timedelta
        from django.utils import timezone as dj_timezone
        from src.apps.auth.models import UserLoginDevice

        stale_at = dj_timezone.now() - timedelta(hours=3)
        zombie_session = uuid.uuid4()
        UserLoginDevice.objects.create(
            user=self.login_user,
            session_id=zombie_session,
            device_name='zombie-device',
            user_agent='',
            access_jti='zombie-a',
            refresh_jti='zombie-r',
            login_at=stale_at,
            last_seen_at=stale_at,
        )

        resp = self.client.post('/api/auth/login', {
            'username': 'logintest',
            'encrypted_password': encrypt_transport_password('LoginTest@123'),
            'device_name': 'fresh-device',
        }, format='json', REMOTE_ADDR='10.0.0.9')
        self.assertEqual(resp.status_code, 200)

        self.assertEqual(
            UserLoginDevice.objects.filter(
                user=self.login_user, revoked_reason=UserLoginDevice.REVOKED_BY_EXPIRED,
            ).count(), 1,
        )
        self.assertEqual(
            UserLoginDevice.objects.filter(
                user=self.login_user, revoked_reason=UserLoginDevice.REVOKED_BY_LIMIT,
            ).count(), 0,
        )
        active = UserLoginDevice.objects.filter(user=self.login_user, revoked_at__isnull=True)
        self.assertEqual(active.count(), 1)
        self.assertEqual(active.get().device_name, 'fresh-device')

        # 僵尸会话的访问令牌在清理后立即失效。
        self.auth_client(token=generate_access_token(
            self.login_user.id, self.login_user.userName, session_id=str(zombie_session), jti='zombie-a',
        ))
        zombie_resp = self.client.get('/api/users/me')
        self.assertEqual(zombie_resp.status_code, 401)

        # 僵尸会话的刷新令牌同样被拉黑，无法轮换出新访问令牌。
        self.client.credentials()
        zombie_refresh = self.client.post('/api/auth/refresh', {
            'refresh': generate_refresh_token(
                self.login_user.id, self.login_user.userName, session_id=str(zombie_session), jti='zombie-r',
            ),
        }, format='json')
        self.assertEqual(zombie_refresh.status_code, 401)


class AuthCaptchaHookTests(BaseTestCase):
    """登录与 Challenge 接口的验证码错误处理测试。"""

    def test_enforce_login_captcha_reports_provider_error_as_server_error(self):
        """验证登录验证码服务商错误返回 500。"""
        from django.test import RequestFactory
        from src.apps.core.captcha.auth_hooks import enforce_login_captcha

        factory = RequestFactory()
        request = factory.post('/api/auth/login', data={}, content_type='application/json')
        with patch('src.apps.core.captcha.auth_hooks._run_login_captcha_check', return_value={
            'required': True,
            'verified': False,
            'code': 'CAPTCHA_PROVIDER_ERROR',
            'msg': '验证码服务商配置或审批错误',
            'captcha': {'provider_error': True},
        }):
            resp = enforce_login_captcha(request, 'logintest', 1)

        self.assertEqual(resp.status_code, 500)
        data = json.loads(resp.content)
        self.assertEqual(data['code'], 'CAPTCHA_PROVIDER_ERROR')

    def test_auth_captcha_challenge_reports_provider_error_as_failure(self) -> None:
        """验证码 Challenge 接口遇到服务商错误时返回失败响应。"""
        with patch('src.apps.auth.api.password_reset.get_required_captcha_challenge', return_value={
            'requireCaptcha': True,
            'captcha': {
                'id': 'traditional',
                'required': True,
                'provider_error': True,
                'msg': '目标插件 captcha-traditional 未加载',
            },
        }):
            resp = self.client.get('/api/auth/captcha/challenge')

        self.assertEqual(resp.status_code, 500)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'CAPTCHA_PROVIDER_ERROR')
        self.assertTrue(data['requireCaptcha'])
        self.assertTrue(data['captcha']['provider_error'])


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class AuthLogoutTests(BaseTestCase):
    """退出登录、令牌吊销与幂等性测试。"""

    def setUp(self):
        """创建属于退出登录测试组的测试用户。"""
        super().setUp()
        from src.apps.user_manager.models import User
        from src.apps.permission_manager.models import PermissionGroup, UserGroupMembership
        group, _ = PermissionGroup.objects.get_or_create(
            key='logout_test_group',
            defaults={'name': '退出登录测试组', 'disable': False, 'builtin': False, 'weight': 200},
        )
        pwd_hash, pwd_salt = encrypt_password('LogoutTest@123')
        self.logout_user = User.objects.create(
            userName='logouttest',
            realName='Logout Test',
            email='logouttest@test.com',
            password=pwd_hash,
            passwordSalt=pwd_salt,
            disable=False,
        )
        UserGroupMembership.objects.get_or_create(
            user=self.logout_user, group=group, context_hash='global', defaults={'contexts': {}},
        )

    def test_logout_success(self):
        """验证已认证用户退出登录返回成功。"""
        self.auth_client()
        resp = self.client.post('/api/auth/logout')
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 1)
        self.assertEqual(self._get_message_text(data), '登出成功')

    def test_logout_blacklists_token(self):
        """验证退出登录后原访问令牌被拒绝。"""
        self.auth_client()
        resp = self.client.post('/api/auth/logout')
        self.assertEqual(resp.status_code, 200)

        resp = self.client.get('/api/auth/status')
        self.assertEqual(resp.status_code, 401)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'NOT_AUTHENTICATED')

    def test_logout_without_token(self):
        """验证未携带 Authorization 头时退出登录仍安全成功。"""
        self.client.credentials()
        resp = self.client.post('/api/auth/logout')
        self.assertEqual(resp.status_code, 200)

    def test_logout_repeat_is_idempotent(self):
        """验证重复退出登录仅记录一条会话撤销事件。"""
        from src.apps.auth.models import UserSessionRevocationEvent

        self.auth_client()
        first = self.client.post('/api/auth/logout')
        second = self.client.post('/api/auth/logout')

        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 200)
        self.assertEqual(
            UserSessionRevocationEvent.objects.filter(
                user_id=self.admin_user.id,
                reason=UserSessionRevocationEvent.REASON_LOGOUT,
            ).count(),
            1,
        )

    def test_logout_revokes_device_refresh_token(self):
        """验证退出登录撤销设备会话并拒绝其刷新令牌。"""
        from src.apps.auth.models import UserSessionRevocationEvent

        resp = self.client.post('/api/auth/login', {
            'username': 'logouttest',
            'encrypted_password': encrypt_transport_password('LogoutTest@123'),
            'device_name': 'logout-device',
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        access = resp.json()['data']['access']
        refresh = resp.json()['data']['refresh']

        self.auth_client(token=access)
        logout_resp = self.client.post('/api/auth/logout')
        self.assertEqual(logout_resp.status_code, 200)
        revocation = UserSessionRevocationEvent.objects.get(user_id=self.logout_user.id)
        self.assertEqual(revocation.reason, UserSessionRevocationEvent.REASON_LOGOUT)
        self.assertTrue(revocation.idempotency_key.startswith("logout-access-token:"))

        self.client.credentials()
        refresh_resp = self.client.post('/api/auth/refresh', {'refresh': refresh}, format='json')
        self.assertEqual(refresh_resp.status_code, 401)
        self.assertEqual(refresh_resp.json()['code'], 'REFRESH_TOKEN_REVOKED')


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class AuthStatusTests(BaseTestCase):
    """认证状态接口与下载票据测试。"""

    def test_status_authenticated(self):
        """验证有效令牌查询状态时返回已认证。"""
        self.auth_client()
        resp = self.client.get('/api/auth/status')
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 1)
        self.assertEqual(self._get_message_text(data), '已登录')
        self.assertTrue(data['data']['authenticated'])
        self.assertEqual(data['data']['user_id'], self.admin_user.id)

    def test_status_unauthenticated(self):
        """验证未提供凭据时状态接口返回 401。"""
        self.client.credentials()
        resp = self.client.get('/api/auth/status')
        self.assertEqual(resp.status_code, 401)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'NOT_AUTHENTICATED')

    def test_http_query_token_is_not_accepted(self):
        """验证 HTTP 接口不接受查询参数传递的 JWT 令牌。"""
        self.client.credentials()
        resp = self.client.get('/api/users/me', {'token': self.admin_token})
        self.assertEqual(resp.status_code, 401)
        data = json.loads(resp.content)
        self.assertEqual(data['code'], 'TOKEN_MISSING')

    def test_download_ticket_allows_short_lived_url_download(self):
        """验证下载票据允许通过 URL 短期下载头像。"""
        self.auth_client()
        ticket_resp = self.client.post('/api/auth/download-ticket')
        self.assertEqual(ticket_resp.status_code, 200)
        ticket = ticket_resp.json()['data']['ticket']

        self.client.credentials()
        resp = self.client.get('/api/users/me/avatar', {'download_ticket': ticket})

        self.assertEqual(resp.status_code, 200)

    def test_download_ticket_is_one_time(self):
        """验证下载票据在第二次使用时被拒绝。"""
        self.auth_client()
        ticket = self.client.post('/api/auth/download-ticket').json()['data']['ticket']
        self.client.credentials()

        first = self.client.get('/api/users/me/avatar', {'download_ticket': ticket})
        second = self.client.get('/api/users/me/avatar', {'download_ticket': ticket})

        self.assertEqual(first.status_code, 200)
        self.assertEqual(second.status_code, 401)


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class DeletedUserAuthTests(BaseTestCase):
    """已删除用户旧令牌失效测试。"""

    def test_deleted_user_is_forced_back_to_login(self):
        """验证已删除用户的 JWT 请求返回 401。"""
        from src.apps.user_manager.models import User
        from src.util.passwordUtils import encrypt_password

        pwd_hash, pwd_salt = encrypt_password('Deleted@123')
        user = User.objects.create(
            userName='deleted_user',
            realName='Deleted User',
            email='deleted@test.com',
            password=pwd_hash,
            passwordSalt=pwd_salt,
            disable=False,
        )
        token = generate_access_token(user.id, user.userName)
        user.delete()

        self.client.credentials(HTTP_AUTHORIZATION=f'Bearer {token}')
        resp = self.client.get('/api/users/me')

        self.assertEqual(resp.status_code, 401)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'NOT_AUTHENTICATED')


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class AuthRefreshTests(BaseTestCase):
    """刷新令牌轮换与拒绝场景测试。"""

    def test_refresh_success(self):
        """验证有效刷新令牌返回新访问/刷新令牌对。"""
        refresh = generate_refresh_token(self.admin_user.id, self.admin_user.userName)
        resp = self.client.post('/api/auth/refresh', {'refresh': refresh}, format='json')
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 1)
        self.assertEqual(self._get_message_text(data), '刷新成功')
        self.assertIn('access', data['data'])
        self.assertIn('refresh', data['data'])

    def test_refresh_rejects_disabled_user(self):
        """验证禁用用户刷新令牌返回 403。"""
        refresh = generate_refresh_token(self.admin_user.id, self.admin_user.userName)
        self.admin_user.disable = True
        self.admin_user.save(update_fields=['disable'])

        resp = self.client.post('/api/auth/refresh', {'refresh': refresh}, format='json')

        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()['code'], 'ACCOUNT_DISABLED')

    def test_refresh_expired_token(self):
        """验证过期刷新令牌返回 401 REFRESH_TOKEN_EXPIRED。"""
        expired_refresh = generate_refresh_token(self.admin_user.id, self.admin_user.userName)
        from src.util.jwtUtils import JWT_SECRET, JWT_ALGORITHM
        import jwt
        payload = jwt.decode(expired_refresh, JWT_SECRET, algorithms=[JWT_ALGORITHM])
        payload['exp'] = time.time() - 100
        payload['iat'] = time.time() - 200
        expired_token = jwt.encode(payload, JWT_SECRET, algorithm=JWT_ALGORITHM)

        resp = self.client.post('/api/auth/refresh', {'refresh': expired_token}, format='json')
        self.assertEqual(resp.status_code, 401)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'REFRESH_TOKEN_EXPIRED')

    def test_refresh_empty_token(self):
        """验证空或缺失的刷新令牌载荷返回 400。"""
        resp = self.client.post('/api/auth/refresh', {'refresh': ''}, format='json')
        self.assertEqual(resp.status_code, 400)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'MISSING_REFRESH_TOKEN')

        resp = self.client.post('/api/auth/refresh', {}, format='json')
        self.assertEqual(resp.status_code, 400)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)

    def test_refresh_invalid_token(self):
        """验证畸形刷新令牌返回 401 REFRESH_TOKEN_INVALID。"""
        resp = self.client.post('/api/auth/refresh', {'refresh': 'invalid.token.here'}, format='json')
        self.assertEqual(resp.status_code, 401)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'REFRESH_TOKEN_INVALID')

    def test_refresh_access_token_as_refresh(self):
        """验证使用访问令牌冒充刷新令牌返回 TOKEN_TYPE_MISMATCH。"""
        access = generate_access_token(self.admin_user.id, self.admin_user.userName)
        resp = self.client.post('/api/auth/refresh', {'refresh': access}, format='json')
        self.assertEqual(resp.status_code, 401)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertEqual(data['code'], 'TOKEN_TYPE_MISMATCH')


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class NodeAuthTests(BaseTestCase):
    """节点 HMAC 认证接口测试。"""

    def setUp(self):
        """创建带存储密钥的测试节点。"""
        super().setUp()
        from src.apps.node_manager.models import Node
        token_hash, token_salt = encrypt_password('correct_node_token')
        self.test_node = Node.objects.create(
            name='test-node-auth',
            token_hash=token_hash,
            token_salt=token_salt,
            description='Test node for auth',
            creator=self.admin_user,
            auth_restrictions_enable=False,
        )
        from src.apps.node_manager.utils.nodeUtil import save_node_token_secret
        save_node_token_secret(self.test_node, 'correct_node_token')

    def test_node_login_success(self):
        """验证有效 HMAC-SHA512 节点认证签发 JWT 且不泄露密钥。"""
        timestamp = str(time.time())
        nonce = str(uuid.uuid4())
        signature = hmac.new(
            b'correct_node_token',
            f'test-node-auth:{timestamp}:{nonce}'.encode('utf-8'),
            hashlib.sha512,
        ).hexdigest()
        resp = self.client.post('/api/auth/node-login', {
            'node_name': 'test-node-auth',
            'timestamp': timestamp,
            'signature': signature,
            'nonce': nonce,
        }, format='json')
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 1)
        self.assertEqual(self._get_message_text(data), '节点认证成功')
        self.assertIn('access', data['data'])
        self.assertIn('refresh', data['data'])
        # 节点登录响应只下发本节点 JWT，不得回吐任何共享密钥字段。
        self.assertNotIn('server_token', data['data'])
        self.assertNotIn('node_token', data['data'])

    def test_node_login_wrong_token(self):
        """验证明文错误节点 token 请求返回 400。"""
        resp = self.client.post('/api/auth/node-login', {
            'node_name': 'test-node-auth',
            'node_token': 'wrong_token',
        }, format='json')
        self.assertEqual(resp.status_code, 400)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertNotIn('access', data.get('data') or {})

    def test_node_login_plaintext_token_is_rejected_even_if_correct(self):
        """验证即便明文节点 token 正确，缺少 HMAC 证明也会被拒绝。"""
        resp = self.client.post('/api/auth/node-login', {
            'node_name': 'test-node-auth',
            'node_token': 'correct_node_token',
        }, format='json')
        self.assertEqual(resp.status_code, 400)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertNotIn('access', data.get('data') or {})

    def test_node_login_nonexistent_node(self):
        """验证认证不存在的节点返回 404。"""
        resp = self.client.post('/api/auth/node-login', {
            'node_name': 'nonexistent-node',
            'timestamp': str(time.time()),
            'signature': 'bad',
            'nonce': str(uuid.uuid4()),
        }, format='json')
        self.assertEqual(resp.status_code, 404)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)
        self.assertEqual(self._get_message_text(data), '节点不存在')

    def test_node_login_missing_fields(self):
        """验证缺少节点认证必填字段返回 400。"""
        resp = self.client.post('/api/auth/node-login', {
            'node_name': '',
            'node_token': '',
        }, format='json')
        self.assertEqual(resp.status_code, 400)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class OTPTests(BaseTestCase):
    """OTP 校验 API 接口测试。"""

    def test_otp_verify_invalid(self):
        """验证无效 OTP 码返回 status 0。"""
        self.auth_client()
        with patch('src.apps.auth.api.otp.otp.verify_2fa', return_value=False):
            resp = self.client.get('/api/auth/otp/verify', {'code': '000000'})
        self.assertEqual(resp.status_code, 200)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], 0)

    def test_otp_verify_missing_code(self):
        """验证缺少 OTP 码查询参数返回 400。"""
        self.auth_client()
        resp = self.client.get('/api/auth/otp/verify')
        self.assertEqual(resp.status_code, 400)
        data = json.loads(resp.content)
        self.assertEqual(data['status'], -1)

    def test_otp_verify_unauthenticated(self):
        """验证未认证的 OTP 校验请求被拒绝。"""
        self.client.credentials()
        resp = self.client.get('/api/auth/otp/verify', {'code': '123456'})
        self.assertIn(resp.status_code, [401, 403, 500])


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class OTPUtilsTests(BaseTestCase):
    """委派至 2FA 服务的旧版 OTP 工具包装测试。"""

    def test_hasOTPBound_true(self):
        """验证 2FA 服务报告已绑定时 ``hasOTPBound`` 返回 True。"""
        from src.apps.auth.utils.otpUtils import hasOTPBound
        with patch('src.apps.auth.utils.otpUtils.user_has_two_factor', return_value=True):
            self.assertTrue(hasOTPBound(self.admin_user))

    def test_hasOTPBound_false_no_record(self):
        """验证无绑定记录时 ``hasOTPBound`` 返回 False。"""
        from src.apps.auth.utils.otpUtils import hasOTPBound
        self.assertFalse(hasOTPBound(self.admin_user))

    def test_hasOTPBound_false_when_service_reports_unbound(self):
        """验证服务报告未绑定时 ``hasOTPBound`` 返回 False。"""
        from src.apps.auth.utils.otpUtils import hasOTPBound
        with patch('src.apps.auth.utils.otpUtils.user_has_two_factor', return_value=False):
            self.assertFalse(hasOTPBound(self.admin_user))

    def test_verify_otp_valid_code(self):
        """验证有效验证码时 ``verify_otp`` 返回 True。"""
        from src.apps.auth.utils.otpUtils import verify_otp
        with patch('src.apps.auth.utils.otpUtils.verify_two_factor', return_value=True):
            self.assertTrue(verify_otp(self.admin_user, '123456'))

    def test_verify_otp_invalid_code(self):
        """验证无效验证码时 ``verify_otp`` 返回 False。"""
        from src.apps.auth.utils.otpUtils import verify_otp
        with patch('src.apps.auth.utils.otpUtils.verify_two_factor', return_value=False):
            self.assertFalse(verify_otp(self.admin_user, '000000'))

    def test_verify_otp_returns_service_result_true(self):
        """验证 ``verify_otp`` 透传 ``verify_two_factor`` 的 True 结果。"""
        from src.apps.auth.utils.otpUtils import verify_otp
        with patch('src.apps.auth.utils.otpUtils.verify_two_factor', return_value=True):
            self.assertTrue(verify_otp(self.admin_user, '123456'))

    def test_verify_otp_returns_service_result_false(self):
        """验证 ``verify_otp`` 透传 ``verify_two_factor`` 的 False 结果。"""
        from src.apps.auth.utils.otpUtils import verify_otp
        with patch('src.apps.auth.utils.otpUtils.verify_two_factor', return_value=False):
            self.assertFalse(verify_otp(self.admin_user, '123456'))

    def test_verify_otp_for_request(self):
        """验证 ``verify_otp_for_request`` 委派给 ``verify_two_factor_for_request``。"""
        from src.apps.auth.utils.otpUtils import verify_otp_for_request
        from django.test import RequestFactory
        factory = RequestFactory()
        request = factory.get('/test')
        request.META['HTTP_AUTHORIZATION'] = f'Bearer {self.admin_token}'
        with patch('src.apps.auth.utils.otpUtils.verify_two_factor_for_request', return_value=True):
            self.assertTrue(verify_otp_for_request(request, '123456'))

    def test_get_user_otp_token_does_not_expose_adapter_secret(self):
        """验证 ``getUserOTP_Token`` 抛出 RuntimeError 而非暴露密钥。"""
        from src.apps.auth.utils.otpUtils import getUserOTP_Token

        with self.assertRaises(RuntimeError):
            getUserOTP_Token(self.admin_user)


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class AuthCodeUtilsTests(BaseTestCase):
    """验证码生成与邮箱缓存辅助函数测试。"""

    def test_generate_verification_code_default_length(self):
        """验证默认验证码为 8 位纯数字。"""
        from src.apps.auth.utils.authCodeUtils import generate_verification_code
        code = generate_verification_code()
        self.assertEqual(len(code), 8)
        self.assertTrue(code.isdigit())

    def test_generate_verification_code_custom_length(self):
        """验证自定义长度生成对应位数的纯数字验证码。"""
        from src.apps.auth.utils.authCodeUtils import generate_verification_code
        for length in [4, 6, 10, 12]:
            code = generate_verification_code(length)
            self.assertEqual(len(code), length)
            self.assertTrue(code.isdigit())

    def test_generate_verification_code_length_zero(self):
        """验证长度为 0 时返回空字符串。"""
        from src.apps.auth.utils.authCodeUtils import generate_verification_code
        code = generate_verification_code(0)
        self.assertEqual(code, '')

    def test_generate_verification_code_randomness(self):
        """验证重复调用生成不同的随机验证码。"""
        from src.apps.auth.utils.authCodeUtils import generate_verification_code
        codes = {generate_verification_code() for _ in range(20)}
        self.assertGreater(len(codes), 1)

    def test_user_otp_is_binding_true(self):
        """验证已绑定 2FA 时 ``user_otp_is_binding`` 返回 True。"""
        from src.apps.auth.utils.authCodeUtils import user_otp_is_binding
        with patch('src.apps.auth.utils.authCodeUtils.user_has_two_factor', return_value=True):
            self.assertTrue(user_otp_is_binding(self.admin_user))

    def test_user_otp_is_binding_false_no_record(self):
        """验证无绑定记录时 ``user_otp_is_binding`` 返回 False。"""
        from src.apps.auth.utils.authCodeUtils import user_otp_is_binding
        self.assertFalse(user_otp_is_binding(self.admin_user))

    def test_user_otp_is_binding_false_when_service_reports_unbound(self):
        """验证服务报告未绑定时 ``user_otp_is_binding`` 返回 False。"""
        from src.apps.auth.utils.authCodeUtils import user_otp_is_binding
        with patch('src.apps.auth.utils.authCodeUtils.user_has_two_factor', return_value=False):
            self.assertFalse(user_otp_is_binding(self.admin_user))

    def test_check_bind_otp_email_code_valid(self):
        """验证匹配的绑定邮箱缓存验证码通过校验。"""
        from src.apps.auth.utils.authCodeUtils import check_bind_otp_email_code
        from django.core.cache import cache
        cache.set(f"{CACHE_KEY_BIND_OTP_EMAIL}_{self.admin_user.id}", {
            'code': '123456',
            'start_time': 0,
            'end_time': 9999999999,
        }, 300)
        self.assertTrue(check_bind_otp_email_code(self.admin_user, '123456'))

    def test_check_bind_otp_email_code_invalid(self):
        """验证不匹配的绑定邮箱缓存验证码校验失败。"""
        from src.apps.auth.utils.authCodeUtils import check_bind_otp_email_code
        from django.core.cache import cache
        cache.set(f"{CACHE_KEY_BIND_OTP_EMAIL}_{self.admin_user.id}", {
            'code': '123456',
            'start_time': 0,
            'end_time': 9999999999,
        }, 300)
        self.assertFalse(check_bind_otp_email_code(self.admin_user, '000000'))

    def test_check_bind_otp_email_code_no_cache(self):
        """验证缺失缓存时绑定邮箱验证码校验失败。"""
        from src.apps.auth.utils.authCodeUtils import check_bind_otp_email_code
        self.assertFalse(check_bind_otp_email_code(self.admin_user, '123456'))

    def test_check_unbind_otp_email_code_valid(self):
        """验证匹配的解绑邮箱缓存验证码通过校验。"""
        from src.apps.auth.utils.authCodeUtils import check_unbind_otp_email_code
        from django.core.cache import cache
        cache.set(f"{CACHE_KEY_UNBIND_OTP_EMAIL}_{self.admin_user.id}", {
            'code': '654321',
            'start_time': 0,
            'end_time': 9999999999,
        }, 300)
        self.assertTrue(check_unbind_otp_email_code(self.admin_user, '654321'))

    def test_check_unbind_otp_email_code_invalid(self):
        """验证不匹配的解绑邮箱缓存验证码校验失败。"""
        from src.apps.auth.utils.authCodeUtils import check_unbind_otp_email_code
        from django.core.cache import cache
        cache.set(f"{CACHE_KEY_UNBIND_OTP_EMAIL}_{self.admin_user.id}", {
            'code': '654321',
            'start_time': 0,
            'end_time': 9999999999,
        }, 300)
        self.assertFalse(check_unbind_otp_email_code(self.admin_user, '000000'))


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class OTPBindTests(BaseTestCase):
    """OTP 绑定邮箱发送、校验与确认接口测试。"""

    @patch('src.apps.auth.api.otp.otp_bind.send_bind_otp_email', return_value=True)
    @patch('src.apps.auth.api.otp.otp_bind.user_otp_is_binding', return_value=False)
    def test_send_email_code_success(self, mock_is_binding, mock_send):
        """验证发送绑定邮箱验证码成功返回 status 1。"""
        from django.core.cache import cache
        cache.delete(f"{CACHE_KEY_BIND_OTP_EMAIL}_{self.admin_user.id}")
        self.auth_client()
        resp = self.client.post('/api/auth/otp/bind/send-email')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('发件成功', self._get_message_text(data))

    @patch('src.apps.auth.api.otp.otp_bind.user_otp_is_binding', return_value=True)
    def test_send_email_code_already_bound(self, mock_is_binding):
        """验证已绑定 OTP 时发送绑定邮箱验证码失败。"""
        self.auth_client()
        resp = self.client.post('/api/auth/otp/bind/send-email')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('已绑定', self._get_message_text(data))

    @patch('src.apps.auth.api.otp.otp_bind.user_otp_is_binding', return_value=False)
    def test_send_email_code_cooldown(self, mock_is_binding):
        """验证冷却期内发送绑定邮箱验证码失败。"""
        from django.core.cache import cache
        import time
        cache.set(f"{CACHE_KEY_BIND_OTP_EMAIL}_{self.admin_user.id}", {
            'code': '123456',
            'start_time': time.time(),
            'end_time': time.time() + 300,
        }, 300)
        self.auth_client()
        resp = self.client.post('/api/auth/otp/bind/send-email')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('冷却中', self._get_message_text(data))

    @patch('src.apps.auth.api.otp.otp_bind.send_bind_otp_email', return_value=False)
    @patch('src.apps.auth.api.otp.otp_bind.user_otp_is_binding', return_value=False)
    def test_send_email_code_send_failure(self, mock_is_binding, mock_send):
        """验证邮件发送失败返回 status -1。"""
        from django.core.cache import cache
        cache.delete(f"{CACHE_KEY_BIND_OTP_EMAIL}_{self.admin_user.id}")
        self.auth_client()
        resp = self.client.post('/api/auth/otp/bind/send-email')
        data = resp.json()
        self.assertEqual(data['status'], -1)
        self.assertIn('发件失败', self._get_message_text(data))

    @patch('src.apps.auth.api.otp.otp_bind.user_otp_is_binding', return_value=True)
    def test_check_email_code_already_bound(self, mock_is_binding):
        """验证已绑定时校验绑定邮箱验证码失败。"""
        self.auth_client()
        resp = self.client.post('/api/auth/otp/bind/verify-email', {
            'code': '123456'
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('已绑定', self._get_message_text(data))

    @patch('src.apps.auth.api.otp.otp_bind.check_bind_otp_email_code', return_value=False)
    @patch('src.apps.auth.api.otp.otp_bind.user_otp_is_binding', return_value=False)
    def test_check_email_code_invalid(self, mock_is_binding, mock_check):
        """验证无效绑定邮箱验证码返回 status 0。"""
        self.auth_client()
        resp = self.client.post('/api/auth/otp/bind/verify-email', {
            'code': 'wrong'
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('验证码不正确', self._get_message_text(data))

    @patch('src.apps.auth.api.otp.otp_bind.check_bind_otp_email_code', return_value=True)
    @patch('src.apps.auth.api.otp.otp_bind.user_otp_is_binding', return_value=False)
    def test_check_email_code_starts_two_factor_bind(self, mock_is_binding, mock_check):
        """验证有效绑定邮箱验证码启动 2FA 绑定并返回二维码数据。"""
        self.auth_client()
        with patch('src.apps.auth.api.otp.otp_bind.start_two_factor_bind', return_value={
            'success': True,
            'qrcode': 'otpauth://totp/test',
            'method': 'totp',
            'secret': 'SECRET',
        }) as mock_start:
            resp = self.client.post('/api/auth/otp/bind/verify-email', {
                'code': '123456'
            }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('qrcode', data['data'])
        mock_start.assert_called_once()

    @patch('src.apps.auth.api.otp.otp_bind.check_bind_otp_email_code', return_value=True)
    @patch('src.apps.auth.api.otp.otp_bind.user_otp_is_binding', return_value=False)
    def test_check_email_code_reports_bind_state_error(self, mock_is_binding, mock_check):
        """验证启动绑定时的状态错误以 status 0 返回。"""
        self.auth_client()
        with patch('src.apps.auth.api.otp.otp_bind.start_two_factor_bind', return_value={
            'success': False,
            'code': '2FA_BIND_STATE_INVALID',
            'msg': '绑定错误，请尝试重新绑定',
        }) as mock_start:
            resp = self.client.post('/api/auth/otp/bind/verify-email', {
                'code': '123456'
            }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('绑定错误', self._get_message_text(data))
        mock_start.assert_called_once()

    @patch('src.apps.auth.api.otp.otp_bind.user_otp_is_binding', return_value=True)
    def test_bind_otp_check_already_bound(self, mock_is_binding):
        """验证已绑定时确认 OTP 绑定失败。"""
        self.auth_client()
        resp = self.client.post('/api/auth/otp/bind', {
            'code': '123456'
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('已绑定', self._get_message_text(data))

    @patch('src.apps.auth.api.otp.otp_bind.user_otp_is_binding', return_value=False)
    def test_bind_otp_check_missing_code(self, mock_is_binding):
        """验证确认 OTP 绑定缺少验证码返回 status -1。"""
        self.auth_client()
        resp = self.client.post('/api/auth/otp/bind', {}, format='json')
        data = resp.json()
        self.assertEqual(data['status'], -1)

    @patch('src.apps.auth.api.otp.otp_bind.user_otp_is_binding', return_value=False)
    def test_bind_otp_check_no_otp_record(self, mock_is_binding):
        """验证缺少 2FA 服务商时返回不可用提示。"""
        self.auth_client()
        resp = self.client.post('/api/auth/otp/bind', {
            'code': '123456'
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('二次验证服务商不可用', self._get_message_text(data))

    @patch('src.apps.auth.api.otp.otp_bind.user_otp_is_binding', return_value=False)
    def test_bind_otp_check_bind_state_invalid(self, mock_is_binding):
        """验证绑定确认状态无效时返回 status 0。"""
        self.auth_client()
        with patch('src.apps.auth.api.otp.otp_bind.confirm_two_factor_bind', return_value={
            'success': False,
            'code': '2FA_BIND_STATE_INVALID',
            'msg': '绑定错误，请尝试重新绑定',
        }) as mock_confirm:
            resp = self.client.post('/api/auth/otp/bind', {
                'code': '123456'
            }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('绑定错误', self._get_message_text(data))
        mock_confirm.assert_called_once()

    @patch('src.apps.auth.api.otp.otp_bind.user_otp_is_binding', return_value=False)
    def test_bind_otp_check_invalid_code(self, mock_is_binding):
        """验证无效确认 OTP 码返回 status 0。"""
        self.auth_client()
        with patch('src.apps.auth.api.otp.otp_bind.confirm_two_factor_bind', return_value={
            'success': False,
            'code': 'INVALID_2FA',
            'msg': '验证码错误',
        }) as mock_confirm:
            resp = self.client.post('/api/auth/otp/bind', {
                'code': '000000'
            }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('验证码错误', self._get_message_text(data))
        mock_confirm.assert_called_once()

    @patch('src.apps.auth.api.otp.otp_bind.user_otp_is_binding', return_value=False)
    def test_bind_otp_check_success(self, mock_is_binding):
        """验证有效确认 OTP 码完成绑定并返回 status 1。"""
        self.auth_client()
        with patch('src.apps.auth.api.otp.otp_bind.confirm_two_factor_bind', return_value={'success': True}) as mock_confirm:
            resp = self.client.post('/api/auth/otp/bind', {
                'code': '123456'
            }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('绑定成功', self._get_message_text(data))
        mock_confirm.assert_called_once()


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class OTPUnbindTests(BaseTestCase):
    """OTP 解绑邮箱发送与确认解绑接口测试。"""

    @patch('src.apps.auth.api.otp.otp_unbind.user_otp_is_binding', return_value=False)
    def test_unbind_send_code_not_bound(self, mock_is_binding):
        """验证未绑定时发送解绑邮箱验证码返回 status 0。"""
        self.auth_client()
        resp = self.client.post('/api/auth/otp/unbind/send-email')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('未绑定', self._get_message_text(data))

    @patch('src.apps.auth.api.otp.otp_unbind.user_otp_is_binding', return_value=True)
    def test_unbind_send_code_cooldown(self, mock_is_binding):
        """验证冷却期内发送解绑邮箱验证码返回 status 0。"""
        from django.core.cache import cache
        import time
        cache.set(f"{CACHE_KEY_UNBIND_OTP_EMAIL}_{self.admin_user.id}", {
            'code': '123456',
            'start_time': time.time(),
            'end_time': time.time() + 300,
        }, 300)
        self.auth_client()
        resp = self.client.post('/api/auth/otp/unbind/send-email')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('冷却中', self._get_message_text(data))

    @patch('src.apps.auth.api.otp.otp_unbind.send_unbind_otp_email', return_value=True)
    @patch('src.apps.auth.api.otp.otp_unbind.user_otp_is_binding', return_value=True)
    def test_unbind_send_code_success(self, mock_is_binding, mock_send):
        """验证发送解绑邮箱验证码成功返回 status 1。"""
        from django.core.cache import cache
        cache.delete(f"{CACHE_KEY_UNBIND_OTP_EMAIL}_{self.admin_user.id}")
        self.auth_client()
        resp = self.client.post('/api/auth/otp/unbind/send-email')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('发件成功', self._get_message_text(data))

    @patch('src.apps.auth.api.otp.otp_unbind.send_unbind_otp_email', return_value=False)
    @patch('src.apps.auth.api.otp.otp_unbind.user_otp_is_binding', return_value=True)
    def test_unbind_send_code_failure(self, mock_is_binding, mock_send):
        """验证解绑邮箱验证码发送失败返回 status -1。"""
        from django.core.cache import cache
        cache.delete(f"{CACHE_KEY_UNBIND_OTP_EMAIL}_{self.admin_user.id}")
        self.auth_client()
        resp = self.client.post('/api/auth/otp/unbind/send-email')
        data = resp.json()
        self.assertEqual(data['status'], -1)
        self.assertIn('发件失败', self._get_message_text(data))

    @patch('src.apps.auth.api.otp.otp_unbind.user_otp_is_binding', return_value=False)
    def test_unbind_otp_not_bound(self, mock_is_binding):
        """验证未绑定时执行解绑返回 status 0。"""
        self.auth_client()
        resp = self.client.post('/api/auth/otp/unbind', {
            'code': '123456'
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('未绑定', self._get_message_text(data))

    @patch('src.apps.auth.api.otp.otp_unbind.check_unbind_otp_email_code', return_value=False)
    @patch('src.apps.auth.api.otp.otp_unbind.user_otp_is_binding', return_value=True)
    def test_unbind_otp_invalid_code(self, mock_is_binding, mock_check):
        """验证解绑邮箱验证码错误返回 status 0。"""
        self.auth_client()
        resp = self.client.post('/api/auth/otp/unbind', {
            'code': 'wrong'
        }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 0)
        self.assertIn('验证码不正确', self._get_message_text(data))

    @patch('src.apps.auth.api.otp.otp_unbind.check_unbind_otp_email_code', return_value=True)
    @patch('src.apps.auth.api.otp.otp_unbind.user_otp_is_binding', return_value=True)
    def test_unbind_otp_success(self, mock_is_binding, mock_check):
        """验证有效解绑邮箱验证码成功解绑并返回 status 1。"""
        self.auth_client()
        with patch('src.apps.auth.api.otp.otp_unbind.unbind_two_factor', return_value={'success': True}) as mock_unbind:
            resp = self.client.post('/api/auth/otp/unbind', {
                'code': '123456'
            }, format='json')
        data = resp.json()
        self.assertEqual(data['status'], 1)
        self.assertIn('已解绑', self._get_message_text(data))
        mock_unbind.assert_called_once()

    @patch('src.apps.auth.api.otp.otp_unbind.check_unbind_otp_email_code', return_value=True)
    @patch('src.apps.auth.api.otp.otp_unbind.user_otp_is_binding', return_value=True)
    def test_unbind_otp_missing_code(self, mock_is_binding, mock_check):
        """验证解绑请求缺少验证码时返回 status -1。"""
        self.auth_client()
        resp = self.client.post('/api/auth/otp/unbind', {}, format='json')
        data = resp.json()
        self.assertEqual(data['status'], -1)
        # 缺少 code 会触发 KeyError，由全局异常处理捕获为服务器内部错误。
        self.assertIn('服务器内部错误', self._get_message_text(data))


class AuthMiddlewarePluginRouteTests(BaseTestCase):
    """认证中间件对插件动态路由的放行与拦截测试。"""

    @patch('src.middleware.AuthMiddleware.verify_token')
    def test_protected_route_returns_503_when_token_revocation_backend_is_down(
        self,
        verify_token_mock,
    ):
        """验证撤销状态后端不可用时受保护路由返回 503。"""
        from src.middleware.AuthMiddleware import AuthMiddleware
        from src.util.jwtUtils import TokenBackendUnavailable

        verify_token_mock.side_effect = TokenBackendUnavailable()
        request = self.client.get(
            '/api/plugins/sample-plugin/jobs/job-1',
            HTTP_AUTHORIZATION='Bearer signed-token',
        ).wsgi_request

        response = AuthMiddleware(lambda req: None).process_request(request)

        self.assertEqual(response.status_code, 503)
        self.assertEqual(response.data['code'], 'AUTH_BACKEND_UNAVAILABLE')

    def test_allow_any_dynamic_plugin_route_skips_jwt_auth(self):
        """验证标记 allowAny 的插件动态路由跳过 JWT 认证。"""
        from src.middleware.AuthMiddleware import AuthMiddleware
        from src.apps.plugin.core.manager import plugin_manager

        registry = plugin_manager.registry
        self.enterContext(patch.object(registry, "_api_routes", {}))
        registry.register_api_route(
            'public-plugin',
            'challenge/<str:provider>',
            lambda request, provider: None,
            methods=['GET'],
            required_permission='allowAny',
        )
        request = self.client.get('/api/plugins/public-plugin/challenge/default').wsgi_request

        self.assertIsNone(AuthMiddleware(lambda req: None).process_request(request))

    def test_signed_webhook_dynamic_plugin_route_skips_jwt_auth(self):
        """只有显式强签名 Webhook 路由可在无用户 JWT 时进入插件验签逻辑。"""
        from src.middleware.AuthMiddleware import AuthMiddleware
        from src.apps.plugin.core.manager import plugin_manager

        registry = plugin_manager.registry
        self.enterContext(patch.object(registry, "_api_routes", {}))
        registry.register_api_route(
            'webhook-plugin',
            'webhooks/repository',
            lambda request: None,
            methods=['POST'],
            authentication='signed_webhook',
            max_body_bytes=1024,
            webhook_verifier=lambda request: True,
        )
        request = self.client.post(
            '/api/plugins/webhook-plugin/webhooks/repository',
            data=b'{}',
            content_type='application/json',
        ).wsgi_request

        self.assertIsNone(AuthMiddleware(lambda req: None).process_request(request))

    def test_plugin_sse_ticket_route_skips_bearer_authentication(self):
        """EventSource 无法设置 Authorization，插件 SSE 由一次性票据认证。"""
        from src.middleware.AuthMiddleware import AuthMiddleware

        request = self.client.get(
            '/api/plugins/sample-plugin/streams/jobs/job-1/stdout/sse',
            {'ws_ticket': 'one-time-ticket'},
        ).wsgi_request

        self.assertIsNone(AuthMiddleware(lambda req: None).process_request(request))

    def test_other_plugin_route_cannot_use_ws_ticket_as_bearer_token(self):
        """仅插件 SSE 订阅路径可进入票据验证视图。"""
        from src.middleware.AuthMiddleware import AuthMiddleware

        request = self.client.get(
            '/api/plugins/sample-plugin/jobs/job-1',
            {'ws_ticket': 'one-time-ticket'},
        ).wsgi_request

        response = AuthMiddleware(lambda req: None).process_request(request)

        self.assertIsNotNone(response)
        self.assertEqual(response.status_code, 401)
        self.assertEqual(response.data['code'], 'TOKEN_MISSING')


class WsTicketPathTests(BaseTestCase):
    """WebSocket/SSE 票据路径白名单与权限测试。"""

    def test_ws_ticket_allows_registered_realtime_paths(self):
        """验证已注册的实时通道路径均可签发票据。"""
        self.auth_client()
        allowed_paths = [
            "/ws/node/terminal/node-1/",
            "/api/plugins/example-extension/streams/jobs/sse",
            "/api/container-images/streams/tasks/sse",
            "/api/dashboard/stream",
            "/api/messages/stream/sse",
            "/api/nodes/installs/streams/tasks/sse",
            "/api/screen/stream",
        ]

        for ticket_path in allowed_paths:
            resp = self.client.post("/api/auth/ws-ticket", {"path": ticket_path}, format="json")
            self.assertEqual(resp.status_code, 200, ticket_path)
            data = resp.json()
            self.assertEqual(data["status"], 1, ticket_path)
            self.assertTrue(data["data"]["ticket"], ticket_path)

    def test_ws_ticket_rejects_unknown_http_path(self):
        """验证未注册的 HTTP 路径申请票据返回 400 INVALID_PATH。"""
        self.auth_client()

        resp = self.client.post("/api/auth/ws-ticket", {"path": "/api/audit/operations"}, format="json")

        self.assertEqual(resp.status_code, 400)
        data = resp.json()
        self.assertEqual(data["code"], "INVALID_PATH")

    def test_ws_ticket_for_install_task_stream_requires_node_edit(self):
        """安装任务流与任务接口同权限：能看节点但不能编辑节点的用户取不到票。"""
        stream_path = "/api/nodes/installs/streams/tasks/sse"
        viewer = self.create_user(
            "install-stream-viewer",
            permission_group=self.create_role("install-stream-viewer", permissions=["node.view", "node.create"]),
        )
        editor = self.create_user(
            "install-stream-editor",
            permission_group=self.create_role("install-stream-editor", permissions=["node.view", "node.edit"]),
        )

        self.auth_client(generate_access_token(viewer.id, viewer.userName))
        resp = self.client.post("/api/auth/ws-ticket", {"path": stream_path}, format="json")
        self.assertEqual(resp.status_code, 403)
        self.assertEqual(resp.json()["code"], "PERMISSION_DENIED")

        self.auth_client(generate_access_token(editor.id, editor.userName))
        resp = self.client.post("/api/auth/ws-ticket", {"path": stream_path}, format="json")
        self.assertEqual(resp.status_code, 200)
        data = resp.json()
        self.assertEqual(data["status"], 1)
        self.assertTrue(data["data"]["ticket"])

        # 其他实时通道不受这条映射影响。
        self.auth_client(generate_access_token(viewer.id, viewer.userName))
        resp = self.client.post("/api/auth/ws-ticket", {"path": "/api/dashboard/stream"}, format="json")
        self.assertEqual(resp.status_code, 200)


class WebSocketAuthMiddlewareTests(TransactionBaseTestCase):
    """WebSocket JWT 认证中间件测试。"""

    def test_missing_websocket_auth_closes_connection(self):
        """验证缺少 WebSocket 认证参数时以 4001 关闭连接。"""
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware

        sent = []

        async def inner(scope, receive, send):
            """记录内层应用被调用的占位协程。

            Args:
                scope: ASGI 连接作用域。
                receive: ASGI 接收回调。
                send: ASGI 发送回调。
            """
            sent.append({'type': 'inner'})

        async def send(message):
            """收集中间件发送的 ASGI 消息。

            Args:
                message: ASGI 出站消息字典。
            """
            sent.append(message)

        middleware = JWTAuthMiddleware(inner)

        run_async(middleware(
            {'query_string': b''},
            lambda: None,
            send,
        ))

        self.assertEqual(sent, [{'type': 'websocket.close', 'code': 4001}])

    def test_ws_ticket_parameter_does_not_authenticate(self):
        """验证旧版 ticket 查询参数不能用于 WebSocket 认证。"""
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware

        sent = []

        async def inner(scope, receive, send):
            """记录内层应用被调用的占位协程。

            Args:
                scope: ASGI 连接作用域。
                receive: ASGI 接收回调。
                send: ASGI 发送回调。
            """
            sent.append({'type': 'inner'})

        async def send(message):
            """收集中间件发送的 ASGI 消息。

            Args:
                message: ASGI 出站消息字典。
            """
            sent.append(message)

        middleware = JWTAuthMiddleware(inner)

        run_async(middleware(
            {'query_string': b'ticket=legacy-ticket'},
            lambda: None,
            send,
        ))

        self.assertEqual(sent, [{'type': 'websocket.close', 'code': 4001}])

    def test_ws_jwt_query_token_authenticates(self):
        """验证查询参数中的有效 JWT 可通过 WebSocket 认证。"""
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
        from src.util.jwtUtils import generate_access_token

        token = generate_access_token(self.admin_user.id, self.admin_user.userName)
        scopes = []

        async def inner(scope, receive, send):
            """记录认证通过后传入内层应用的 ASGI 作用域。

            Args:
                scope: ASGI 连接作用域。
                receive: ASGI 接收回调。
                send: ASGI 发送回调。
            """
            scopes.append(scope)

        async def send(message):
            """忽略出站 ASGI 消息的占位回调。

            Args:
                message: ASGI 出站消息字典。
            """
            return None

        middleware = JWTAuthMiddleware(inner)

        run_async(middleware(
            {'query_string': f'token={token}'.encode()},
            lambda: None,
            send,
        ))

        self.assertEqual(len(scopes), 1)
        self.assertEqual(scopes[0]['user_id'], self.admin_user.id)

    def test_ws_jwt_authorization_header_can_be_reused(self):
        """验证 Authorization 请求头中的 JWT 可在多次连接中复用。"""
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
        from src.util.jwtUtils import generate_access_token

        token = generate_access_token(self.admin_user.id, self.admin_user.userName)
        scopes = []

        async def inner(scope, receive, send):
            """记录认证通过后传入内层应用的 ASGI 作用域。

            Args:
                scope: ASGI 连接作用域。
                receive: ASGI 接收回调。
                send: ASGI 发送回调。
            """
            scopes.append(scope)

        async def send(message):
            """忽略出站 ASGI 消息的占位回调。

            Args:
                message: ASGI 出站消息字典。
            """
            return None

        middleware = JWTAuthMiddleware(inner)

        run_async(middleware(
            {'query_string': b'', 'headers': [(b'authorization', f'Bearer {token}'.encode())]},
            lambda: None,
            send,
        ))
        run_async(middleware(
            {'query_string': b'', 'headers': [(b'authorization', f'Bearer {token}'.encode())]},
            lambda: None,
            send,
        ))

        self.assertEqual(len(scopes), 2)
        self.assertEqual(scopes[0]['user_id'], self.admin_user.id)

    def test_ws_jwt_invalid_token_closes_connection(self):
        """验证无效 JWT 以 4001 关闭 WebSocket 连接。"""
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware

        sent = []

        async def inner(scope, receive, send):
            """记录内层应用被调用的占位协程。

            Args:
                scope: ASGI 连接作用域。
                receive: ASGI 接收回调。
                send: ASGI 发送回调。
            """
            sent.append({'type': 'inner'})

        async def send(message):
            """收集中间件发送的 ASGI 消息。

            Args:
                message: ASGI 出站消息字典。
            """
            sent.append(message)

        middleware = JWTAuthMiddleware(inner)

        run_async(middleware(
            {'query_string': b'token=invalid-token'},
            lambda: None,
            send,
        ))

        self.assertEqual(sent, [{'type': 'websocket.close', 'code': 4001}])

    def test_ws_jwt_expired_token_closes_connection(self):
        """验证过期 JWT 以 4001 关闭 WebSocket 连接。"""
        import time
        import uuid
        import jwt
        from django.conf import settings
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
        from src.util.jwtUtils import JWT_ALGORITHM

        sent = []

        async def inner(scope, receive, send):
            """记录内层应用被调用的占位协程。

            Args:
                scope: ASGI 连接作用域。
                receive: ASGI 接收回调。
                send: ASGI 发送回调。
            """
            sent.append({'type': 'inner'})

        async def send(message):
            """收集中间件发送的 ASGI 消息。

            Args:
                message: ASGI 出站消息字典。
            """
            sent.append(message)

        expired_token = jwt.encode({
            'sub': str(uuid.uuid4()),
            'user_id': self.admin_user.id,
            'username': self.admin_user.userName,
            'type': 'access',
            'is_node': False,
            'iat': time.time() - 120,
            'exp': time.time() - 60,
        }, settings.SECRET_KEY, algorithm=JWT_ALGORITHM)

        middleware = JWTAuthMiddleware(inner)

        run_async(middleware(
            {'query_string': f'token={expired_token}'.encode()},
            lambda: None,
            send,
        ))

        self.assertEqual(sent, [{'type': 'websocket.close', 'code': 4001}])


@override_settings(
    CACHES={
        'default': {
            'BACKEND': 'django.core.cache.backends.locmem.LocMemCache',
        }
    },
    CHANNEL_LAYERS={
        'default': {
            'BACKEND': 'channels.layers.InMemoryChannelLayer',
        }
    },
)
class WebSocketAuthMiddlewareThreadedTests(TransactionTestCase):
    """WebSocket 认证中间件异步 ORM 线程安全测试。"""

    def test_ws_jwt_session_token_authenticates_without_async_orm_warning(self):
        """验证带会话 ID 的 WebSocket JWT 鉴权不触发异步 ORM 告警。"""
        from src.middleware.JWTWebSocketMiddleware import JWTAuthMiddleware
        from src.util.jwtUtils import generate_access_token

        session_id = 'ws-session-async-safety'
        access_jti = 'ws-session-async-safety-access'
        token = generate_access_token(
            1,
            'admin',
            session_id=session_id,
            jti=access_jti,
        )

        scopes = []

        async def inner(scope, receive, send):
            """记录认证通过后传入内层应用的 ASGI 作用域。

            Args:
                scope: ASGI 连接作用域。
                receive: ASGI 接收回调。
                send: ASGI 发送回调。
            """
            scopes.append(scope)

        async def send(message):
            """忽略出站 ASGI 消息的占位回调。

            Args:
                message: ASGI 出站消息字典。
            """
            return None

        middleware = JWTAuthMiddleware(inner)

        def validate_token_session_side_effect(payload):
            """模拟在会话校验路径内执行同步 ORM 查询。

            Args:
                payload: 已验证的 JWT 令牌载荷。
            """
            from src.apps.user_manager.models import User
            User.objects.count()

        with patch('src.util.jwtUtils.Log.warning') as mock_warning, patch.object(
            JWTAuthMiddleware,
            '_check_user_disabled',
            return_value=False,
        ), patch(
            'src.apps.auth.services.login_devices.validate_token_session',
            side_effect=validate_token_session_side_effect,
        ) as mock_validate:
            run_async(middleware(
                {'query_string': f'token={token}'.encode()},
                lambda: None,
                send,
            ))

        self.assertEqual(len(scopes), 1)
        self.assertEqual(scopes[0]['user_id'], 1)
        self.assertEqual(scopes[0]['jwt_payload'].session_id, session_id)
        # 握手与入站消息刷新都会重验 token 会话，至少一次即满足契约。
        self.assertGreaterEqual(mock_validate.call_count, 1)
        mock_warning.assert_not_called()
